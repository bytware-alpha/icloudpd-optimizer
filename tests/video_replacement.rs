use std::fs;
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Duration;

use icloudpd_optimizer::upload::{CloudKitDatabaseScope, CloudKitLibraryDestination};
use icloudpd_optimizer::video::VideoFile;
use icloudpd_optimizer::video_replacement::{
    PreparedVideoReplacement, VideoPreparation, VideoRecord, VideoReplacementBackend,
    VideoReplacementError, prepare_video_replacement,
};
use sha2::{Digest, Sha256};
use uuid::Uuid;

#[derive(Default)]
struct Photos {
    original: Option<(VideoRecord, Vec<u8>)>,
    replacement: Option<(VideoRecord, Vec<u8>)>,
    recently_deleted: Option<VideoRecord>,
    upload_receipt: Option<VideoRecord>,
    upload_ids: Vec<Uuid>,
    move_calls: usize,
    lose_upload_response: bool,
    lose_move_response: bool,
    delay_move: bool,
    change_replacement_during_move: bool,
}

impl VideoReplacementBackend for Photos {
    type Error = io::Error;

    fn download_active(
        &mut self,
        expected: &VideoRecord,
        sink: &mut dyn Write,
    ) -> io::Result<Option<VideoRecord>> {
        let item = if expected.record_name == "original" {
            &self.original
        } else {
            &self.replacement
        };
        let Some((record, bytes)) = item else {
            return Ok(None);
        };
        sink.write_all(bytes)?;
        Ok(Some(record.clone()))
    }

    fn upload_replacement(
        &mut self,
        original: &VideoRecord,
        operation_id: Uuid,
        expected: &VideoFile,
        source: &mut dyn Read,
    ) -> io::Result<VideoRecord> {
        let already_uploaded = self.upload_ids.contains(&operation_id);
        self.upload_ids.push(operation_id);
        if !already_uploaded {
            let mut bytes = Vec::new();
            source.read_to_end(&mut bytes)?;
            assert_eq!(expected.bytes, bytes.len() as u64);
            assert_eq!(expected.sha256, format!("{:x}", Sha256::digest(&bytes)));
            let record = VideoRecord {
                library: original.library.clone(),
                record_name: "replacement".into(),
                revision: "replacement-v1".into(),
            };
            self.replacement = Some((record, bytes));
        }
        if std::mem::take(&mut self.lose_upload_response) {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "upload timeout"));
        }
        Ok(self
            .upload_receipt
            .as_ref()
            .unwrap_or(&self.replacement.as_ref().unwrap().0)
            .clone())
    }

    fn move_to_recently_deleted(
        &mut self,
        original: &VideoRecord,
        replacement: &VideoRecord,
    ) -> io::Result<()> {
        self.move_calls += 1;
        if self.change_replacement_during_move {
            self.replacement.as_mut().unwrap().0.revision = "raced".into();
        }
        if self.original.as_ref().map(|(record, _)| record) != Some(original)
            || self.replacement.as_ref().map(|(record, _)| record) != Some(replacement)
        {
            return Err(io::Error::other("record revision changed during switch"));
        }
        if !self.delay_move {
            self.recently_deleted = self.original.take().map(|(record, _)| record);
        }
        if self.lose_move_response {
            Err(io::Error::new(io::ErrorKind::TimedOut, "move timeout"))
        } else {
            Ok(())
        }
    }

    fn lookup_recently_deleted(&mut self, _: &VideoRecord) -> io::Result<Option<VideoRecord>> {
        Ok(self.recently_deleted.clone())
    }
}

struct Fixture {
    directory: tempfile::TempDir,
    archive: PathBuf,
    original: VideoRecord,
    bytes: Vec<u8>,
    photos: Photos,
}

impl Fixture {
    fn new() -> Option<Self> {
        for executable in ["ffmpeg", "ffprobe"] {
            if !Command::new(executable)
                .arg("-version")
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|status| status.success())
            {
                eprintln!("ffmpeg and ffprobe are required for this test");
                return None;
            }
        }
        let directory = tempfile::tempdir().unwrap();
        let input = directory.path().join("original.mov");
        let generated = Command::new("ffmpeg")
            .args([
                "-nostdin",
                "-v",
                "error",
                "-f",
                "lavfi",
                "-i",
                "testsrc2=size=320x180:rate=30",
                "-t",
                "1",
                "-c:v",
                "libx264",
                "-pix_fmt",
                "yuv420p",
                "-preset",
                "ultrafast",
                "-crf",
                "8",
            ])
            .arg(&input)
            .output()
            .unwrap();
        assert!(
            generated.status.success(),
            "{}",
            String::from_utf8_lossy(&generated.stderr)
        );
        let bytes = fs::read(&input).unwrap();
        let original = VideoRecord {
            library: CloudKitLibraryDestination {
                database_scope: CloudKitDatabaseScope::Shared,
                zone_name: "SharedSync-library".into(),
                owner_record_name: Some("library-owner".into()),
            },
            record_name: "original".into(),
            revision: "original-v1".into(),
        };
        let photos = Photos {
            original: Some((original.clone(), bytes.clone())),
            ..Photos::default()
        };
        let archive = directory.path().join("archived.mov");
        Some(Self {
            directory,
            archive,
            original,
            bytes,
            photos,
        })
    }

    fn prepare(&mut self, grace: Duration) -> Box<PreparedVideoReplacement> {
        let VideoPreparation::Prepared(prepared) = prepare_video_replacement(
            &mut self.photos,
            self.original.clone(),
            &self.archive,
            grace,
        )
        .unwrap() else {
            panic!("fixture must produce a smaller HEVC video")
        };
        prepared
    }
}

#[test]
fn ffmpeg_replacement_archives_exact_original_before_verified_upload_and_move() {
    let Some(mut fixture) = Fixture::new() else {
        return;
    };
    let mut prepared = fixture.prepare(Duration::ZERO);
    assert_eq!(fs::read(&fixture.archive).unwrap(), fixture.bytes);
    assert!(prepared.commit(&mut fixture.photos).is_err());
    assert_eq!(fixture.photos.move_calls, 0);
    prepared.verify_upload(&mut fixture.photos).unwrap();

    let (replacement, bytes) = fixture.photos.replacement.as_ref().unwrap();
    assert_eq!(replacement.library, fixture.original.library);
    assert_ne!(replacement.record_name, fixture.original.record_name);
    assert!(bytes.len() < fixture.bytes.len());
    let uploaded = fixture.directory.path().join("uploaded.mov");
    fs::write(&uploaded, bytes).unwrap();
    let probe = Command::new("ffprobe")
        .args([
            "-v",
            "error",
            "-select_streams",
            "v:0",
            "-show_entries",
            "stream=codec_name,codec_tag_string",
            "-of",
            "csv=p=0",
        ])
        .arg(uploaded)
        .output()
        .unwrap();
    assert!(probe.status.success());
    assert_eq!(str::from_utf8(&probe.stdout).unwrap().trim(), "hevc,hvc1");

    prepared.commit(&mut fixture.photos).unwrap();
    prepared.commit(&mut fixture.photos).unwrap();
    assert!(fixture.photos.original.is_none());
    assert_eq!(
        fixture.photos.recently_deleted.as_ref(),
        Some(&fixture.original)
    );
    assert_eq!(fixture.photos.move_calls, 1);
    assert_eq!(fixture.photos.upload_ids.len(), 1);
    drop(prepared);
    assert_eq!(fs::read(&fixture.archive).unwrap(), fixture.bytes);
}

#[test]
fn requires_elapsed_grace_and_rechecks_both_cloud_records_and_archive() {
    let Some(mut fixture) = Fixture::new() else {
        return;
    };
    let mut waiting = fixture.prepare(Duration::from_secs(60));
    waiting.verify_upload(&mut fixture.photos).unwrap();
    assert!(matches!(
        waiting.commit(&mut fixture.photos),
        Err(VideoReplacementError::GracePending(_))
    ));
    assert_eq!(fixture.photos.move_calls, 0);

    let mut prepared = fixture.prepare(Duration::ZERO);
    prepared.verify_upload(&mut fixture.photos).unwrap();
    let (record, bytes) = fixture.photos.replacement.take().unwrap();
    assert!(prepared.commit(&mut fixture.photos).is_err());
    let mut stale = record.clone();
    stale.revision = "replacement-v2".into();
    fixture.photos.replacement = Some((stale, bytes.clone()));
    assert!(prepared.commit(&mut fixture.photos).is_err());
    let mut wrong_owner = record.clone();
    wrong_owner.library.owner_record_name = Some("other-owner".into());
    fixture.photos.replacement = Some((wrong_owner, bytes.clone()));
    assert!(prepared.commit(&mut fixture.photos).is_err());
    let mut corrupt = bytes.clone();
    corrupt[0] ^= 1;
    fixture.photos.replacement = Some((record.clone(), corrupt));
    assert!(prepared.commit(&mut fixture.photos).is_err());
    fixture.photos.replacement = Some((record, bytes));

    let (original, bytes) = fixture.photos.original.take().unwrap();
    assert!(prepared.commit(&mut fixture.photos).is_err());
    let mut stale = original.clone();
    stale.revision = "original-v2".into();
    fixture.photos.original = Some((stale, bytes.clone()));
    assert!(prepared.commit(&mut fixture.photos).is_err());
    let mut corrupt = bytes.clone();
    corrupt[0] ^= 1;
    fixture.photos.original = Some((original.clone(), corrupt));
    assert!(prepared.commit(&mut fixture.photos).is_err());
    fixture.photos.original = Some((original, bytes));

    fs::remove_file(&fixture.archive).unwrap();
    assert!(prepared.commit(&mut fixture.photos).is_err());
    let mut corrupt = fixture.bytes.clone();
    corrupt[0] ^= 1;
    fs::write(&fixture.archive, corrupt).unwrap();
    assert!(prepared.commit(&mut fixture.photos).is_err());
    assert_eq!(fixture.photos.move_calls, 0);
}

#[test]
fn invalid_receipts_and_corrupt_upload_readback_do_not_authorize_move() {
    let Some(mut fixture) = Fixture::new() else {
        return;
    };
    let mut prepared = fixture.prepare(Duration::ZERO);
    fixture.photos.upload_receipt = Some(fixture.original.clone());
    assert!(prepared.verify_upload(&mut fixture.photos).is_err());
    let mut wrong_library = fixture.photos.replacement.as_ref().unwrap().0.clone();
    wrong_library.library = CloudKitLibraryDestination::primary_sync();
    wrong_library.library.owner_record_name = fixture.original.library.owner_record_name.clone();
    fixture.photos.upload_receipt = Some(wrong_library);
    assert!(prepared.verify_upload(&mut fixture.photos).is_err());

    fixture.photos.upload_receipt = None;
    fixture.photos.replacement.as_mut().unwrap().1[0] ^= 1;
    assert!(prepared.verify_upload(&mut fixture.photos).is_err());
    assert!(prepared.commit(&mut fixture.photos).is_err());
    assert_eq!(fixture.photos.move_calls, 0);
    fixture.photos.replacement.as_mut().unwrap().1[0] ^= 1;
    prepared.verify_upload(&mut fixture.photos).unwrap();
    assert_eq!(fixture.photos.upload_ids.len(), 3);
    assert!(
        fixture
            .photos
            .upload_ids
            .windows(2)
            .all(|ids| ids[0] == ids[1])
    );
}

#[test]
fn primary_library_requires_an_explicit_owner_identity() {
    let directory = tempfile::tempdir().unwrap();
    let archive = directory.path().join("archive.mov");
    for owner in [
        None,
        Some(""),
        Some("_defaultOwner"),
        Some("__defaultOwner__"),
    ] {
        let mut library = CloudKitLibraryDestination::primary_sync();
        library.owner_record_name = owner.map(str::to_owned);
        let original = VideoRecord {
            library,
            record_name: "original".into(),
            revision: "original-v1".into(),
        };
        let result =
            prepare_video_replacement(&mut Photos::default(), original, &archive, Duration::ZERO);
        assert!(matches!(
            result,
            Err(VideoReplacementError::Proof("invalid original record"))
        ));
        assert!(!archive.exists());
    }
}

#[test]
fn reconciles_lost_upload_and_delayed_move_responses_without_duplicate_move() {
    let Some(mut fixture) = Fixture::new() else {
        return;
    };
    let mut prepared = fixture.prepare(Duration::ZERO);
    fixture.photos.lose_upload_response = true;
    assert!(prepared.verify_upload(&mut fixture.photos).is_err());
    assert!(prepared.commit(&mut fixture.photos).is_err());
    prepared.verify_upload(&mut fixture.photos).unwrap();
    assert_eq!(fixture.photos.upload_ids.len(), 2);
    assert_eq!(fixture.photos.upload_ids[0], fixture.photos.upload_ids[1]);

    fixture.photos.lose_move_response = true;
    fixture.photos.delay_move = true;
    assert!(prepared.commit(&mut fixture.photos).is_err());
    assert!(matches!(
        prepared.commit(&mut fixture.photos),
        Err(VideoReplacementError::MoveUnconfirmed)
    ));
    let mut wrong_tombstone = fixture.original.clone();
    wrong_tombstone.revision = "original-v2".into();
    fixture.photos.recently_deleted = Some(wrong_tombstone);
    assert!(prepared.commit(&mut fixture.photos).is_err());
    fixture.photos.recently_deleted = fixture.photos.original.take().map(|(record, _)| record);
    prepared.commit(&mut fixture.photos).unwrap();
    assert_eq!(fixture.photos.move_calls, 1);
}

#[test]
fn refuses_archive_overwrite_and_blocks_changes_during_conditional_move() {
    let Some(mut fixture) = Fixture::new() else {
        return;
    };
    fs::write(&fixture.archive, b"existing recovery copy").unwrap();
    let result = prepare_video_replacement(
        &mut fixture.photos,
        fixture.original.clone(),
        &fixture.archive,
        Duration::ZERO,
    );
    assert!(result.is_err());
    assert_eq!(
        fs::read(&fixture.archive).unwrap(),
        b"existing recovery copy"
    );
    assert!(fixture.photos.upload_ids.is_empty());
    fs::remove_file(&fixture.archive).unwrap();

    let mut prepared = fixture.prepare(Duration::ZERO);
    prepared.verify_upload(&mut fixture.photos).unwrap();
    fixture.photos.change_replacement_during_move = true;
    assert!(prepared.commit(&mut fixture.photos).is_err());
    assert_eq!(fixture.photos.move_calls, 1);
    assert!(fixture.photos.original.is_some());
    assert!(fixture.photos.recently_deleted.is_none());
}
