//! Staged video replacement over a backend that can attest exact video revisions.

use std::error::Error;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

use crate::upload::{CloudKitLibraryDestination, validate_library_destination};
use crate::video::{
    self, StagingDirectory, VideoError, VideoFile, VideoOutcome, fingerprint_reader,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VideoRecord {
    pub library: CloudKitLibraryDestination,
    pub record_name: String,
    pub revision: String,
}

impl VideoRecord {
    fn valid(&self) -> bool {
        self.library
            .owner_record_name
            .as_deref()
            .is_some_and(|owner| !matches!(owner, "_defaultOwner" | "__defaultOwner__"))
            && validate_library_destination(&self.library).is_ok()
            && [&self.record_name, &self.revision]
                .into_iter()
                .all(|field| {
                    !field.is_empty()
                        && field.trim() == field
                        && !field.chars().any(char::is_control)
                })
    }
}

/// A backend bound to the same Photos account throughout a replacement. Within
/// that account, each scoped record revision identifies immutable complete
/// video resource bytes. Changing any of those bytes must change its revision.
pub trait VideoReplacementBackend {
    type Error: Error + 'static;

    /// Stream the active standalone video resource and identify the exact record revision
    /// those bytes belong to. Return `None` if the record has no active video resource.
    fn download_active(
        &mut self,
        expected: &VideoRecord,
        sink: &mut dyn Write,
    ) -> Result<Option<VideoRecord>, Self::Error>;

    /// Create a separate HEVC video in the original's library and bind the
    /// returned record to this operation ID. Reusing the ID must resolve to that
    /// same upload even if an earlier response was lost. An unrelated record
    /// with identical bytes cannot serve as the operation's receipt.
    fn upload_replacement(
        &mut self,
        original: &VideoRecord,
        operation_id: Uuid,
        expected: &VideoFile,
        source: &mut dyn Read,
    ) -> Result<VideoRecord, Self::Error>;

    /// Move the original to Recently Deleted only if both records are still active at
    /// the exact supplied revisions. This check and the move must be atomic.
    fn move_to_recently_deleted(
        &mut self,
        original: &VideoRecord,
        replacement: &VideoRecord,
    ) -> Result<(), Self::Error>;

    /// Read Recently Deleted independently and identify the original's pre-move revision.
    fn lookup_recently_deleted(
        &mut self,
        original: &VideoRecord,
    ) -> Result<Option<VideoRecord>, Self::Error>;
}

#[derive(Debug, Error)]
pub enum VideoReplacementError<E: Error + 'static> {
    #[error("video replacement file operation failed: {0}")]
    Io(#[from] io::Error),
    #[error("video compression failed: {0}")]
    Compression(#[from] VideoError),
    #[error("video replacement backend failed during {stage}: {source}")]
    Backend { stage: &'static str, source: E },
    #[error("video replacement proof failed: {0}")]
    Proof(&'static str),
    #[error("video replacement grace period has {0:?} remaining")]
    GracePending(Duration),
    #[error("original move is unconfirmed by Recently Deleted")]
    MoveUnconfirmed,
}

pub enum VideoPreparation {
    Prepared(Box<PreparedVideoReplacement>),
    Skipped { reason: &'static str },
}

/// In-process operation state. The archive survives this preparation being dropped.
/// The caller must keep it in a directory under their control. The workflow
/// verifies the archive immediately before sending the move, and continued
/// retention depends on the archive storage.
pub struct PreparedVideoReplacement {
    original: VideoRecord,
    archive: PathBuf,
    original_file: VideoFile,
    candidate: VideoFile,
    staging: StagingDirectory,
    operation_id: Uuid,
    grace: Duration,
    replacement: Option<VideoRecord>,
    verified_at: Option<Instant>,
    move_attempted: bool,
}

const CANDIDATE_NAME: &str = "replacement.mov";

pub fn prepare_video_replacement<B: VideoReplacementBackend>(
    backend: &mut B,
    original: VideoRecord,
    archive: &Path,
    grace: Duration,
) -> Result<VideoPreparation, VideoReplacementError<B::Error>> {
    if !original.valid() {
        return Err(VideoReplacementError::Proof("invalid original record"));
    }
    let archive_name = archive
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "archive must name a file"))?;
    let parent = archive
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
        .canonicalize()?;
    let archive = parent.join(archive_name);
    let staging = StagingDirectory::new(&parent)?;
    let snapshot = staging.0.join("original.mov");
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&snapshot)?;
    let found = backend
        .download_active(&original, &mut file)
        .map_err(|source| VideoReplacementError::Backend {
            stage: "original download",
            source,
        })?;
    if found.as_ref() != Some(&original) {
        return Err(VideoReplacementError::Proof(
            "original revision changed or missing",
        ));
    }
    file.sync_all()?;
    drop(file);

    let outcome = video::compress(&snapshot, &staging.0.join(CANDIDATE_NAME))?;
    let (original_file, candidate) = match outcome {
        VideoOutcome::Compressed { input, output, .. } => (input, output),
        VideoOutcome::Skipped { reason } => return Ok(VideoPreparation::Skipped { reason }),
    };

    // Publish without overwriting any existing recovery copy. An exact archive from
    // an earlier attempt can be reused after checking its full contents.
    match fs::hard_link(&snapshot, &archive) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error.into()),
    }
    let archive_file = open_verified(&archive, &original_file)?;
    archive_file.sync_all()?;
    File::open(&parent)?.sync_all()?;
    fs::remove_file(snapshot)?;

    Ok(VideoPreparation::Prepared(Box::new(
        PreparedVideoReplacement {
            original,
            archive,
            original_file,
            candidate,
            staging,
            operation_id: Uuid::new_v4(),
            grace,
            replacement: None,
            verified_at: None,
            move_attempted: false,
        },
    )))
}

impl PreparedVideoReplacement {
    pub fn verify_upload<B: VideoReplacementBackend>(
        &mut self,
        backend: &mut B,
    ) -> Result<&VideoRecord, VideoReplacementError<B::Error>> {
        open_verified(&self.archive, &self.original_file)?;
        if self.replacement.is_none() {
            let mut candidate =
                open_verified(&self.staging.0.join(CANDIDATE_NAME), &self.candidate)?;
            let receipt = backend
                .upload_replacement(
                    &self.original,
                    self.operation_id,
                    &self.candidate,
                    &mut candidate,
                )
                .map_err(|source| VideoReplacementError::Backend {
                    stage: "replacement upload",
                    source,
                })?;
            if !receipt.valid()
                || receipt.library != self.original.library
                || receipt.record_name == self.original.record_name
            {
                return Err(VideoReplacementError::Proof("invalid replacement record"));
            }
            self.replacement = Some(receipt);
        }
        let replacement = self.replacement.as_ref().expect("upload receipt recorded");
        verify_replacement(backend, replacement, &self.candidate)?;
        self.verified_at.get_or_insert_with(Instant::now);
        Ok(replacement)
    }

    pub fn commit<B: VideoReplacementBackend>(
        &mut self,
        backend: &mut B,
    ) -> Result<(), VideoReplacementError<B::Error>> {
        let (Some(replacement), Some(verified_at)) = (&self.replacement, self.verified_at) else {
            return Err(VideoReplacementError::Proof(
                "replacement upload not verified",
            ));
        };
        if let Some(remaining) = self.grace.checked_sub(verified_at.elapsed())
            && !remaining.is_zero()
        {
            return Err(VideoReplacementError::GracePending(remaining));
        }
        // Once a move was sent, only independent readback can resolve it.
        if self.move_attempted {
            return self.confirm_move(backend);
        }

        verify_replacement(backend, replacement, &self.candidate)?;
        let Some((found, original_file)) = download_fingerprint(backend, &self.original)? else {
            return Err(VideoReplacementError::Proof("original no longer active"));
        };
        if found != self.original || original_file != self.original_file {
            return Err(VideoReplacementError::Proof(
                "original revision or bytes changed",
            ));
        }
        let _verified_archive = open_verified(&self.archive, &self.original_file)?;

        self.move_attempted = true;
        let moved = backend.move_to_recently_deleted(&self.original, replacement);
        match (self.confirm_move(backend), moved) {
            (Ok(()), _) => Ok(()),
            (Err(VideoReplacementError::MoveUnconfirmed), Err(source)) => {
                Err(VideoReplacementError::Backend {
                    stage: "original move",
                    source,
                })
            }
            (confirmation, _) => confirmation,
        }
    }

    fn confirm_move<B: VideoReplacementBackend>(
        &self,
        backend: &mut B,
    ) -> Result<(), VideoReplacementError<B::Error>> {
        let found = backend
            .lookup_recently_deleted(&self.original)
            .map_err(|source| VideoReplacementError::Backend {
                stage: "Recently Deleted readback",
                source,
            })?;
        if found.as_ref() == Some(&self.original) {
            Ok(())
        } else {
            Err(VideoReplacementError::MoveUnconfirmed)
        }
    }
}

fn verify_replacement<B: VideoReplacementBackend>(
    backend: &mut B,
    expected: &VideoRecord,
    candidate: &VideoFile,
) -> Result<(), VideoReplacementError<B::Error>> {
    if download_fingerprint(backend, expected)?
        .is_some_and(|(found, actual)| found == *expected && actual == *candidate)
    {
        Ok(())
    } else {
        Err(VideoReplacementError::Proof(
            "replacement revision or bytes differ or are missing",
        ))
    }
}

fn download_fingerprint<B: VideoReplacementBackend>(
    backend: &mut B,
    expected: &VideoRecord,
) -> Result<Option<(VideoRecord, VideoFile)>, VideoReplacementError<B::Error>> {
    let mut sink = DigestWriter::default();
    let record = backend
        .download_active(expected, &mut sink)
        .map_err(|source| VideoReplacementError::Backend {
            stage: "active video readback",
            source,
        })?;
    Ok(record.map(|record| (record, sink.finish())))
}

fn open_verified(path: &Path, expected: &VideoFile) -> io::Result<File> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    if !file.metadata()?.is_file() || fingerprint_reader(&mut file)? != *expected {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "video fingerprint mismatch",
        ));
    }
    file.rewind()?;
    Ok(file)
}

#[derive(Default)]
struct DigestWriter {
    digest: Sha256,
    bytes: u64,
}

impl DigestWriter {
    fn finish(self) -> VideoFile {
        VideoFile {
            bytes: self.bytes,
            sha256: format!("{:x}", self.digest.finalize()),
        }
    }
}

impl Write for DigestWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.bytes = self
            .bytes
            .checked_add(buf.len() as u64)
            .ok_or_else(|| io::Error::other("video exceeds maximum size"))?;
        self.digest.update(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
