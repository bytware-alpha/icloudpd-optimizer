use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::{ffi::CString, os::unix::ffi::OsStrExt};

use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

use crate::workflow::IcloudpdLocalMirrorProof;

const HASH_BUFFER_BYTES: usize = 1024 * 1024;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IcloudpdLocalMirrorRequest {
    pub uploaded_heic_asset_id: String,
    pub uploaded_heic_sha256: String,
    pub uploaded_heic_path: PathBuf,
    pub size_bytes: u64,
    pub icloudpd_download_path: PathBuf,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct FileIdentity {
    sha256: String,
    size_bytes: u64,
}

pub fn ensure_icloudpd_local_mirror(
    request: IcloudpdLocalMirrorRequest,
) -> Result<IcloudpdLocalMirrorProof, LocalMirrorError> {
    require_non_empty_path("uploaded_heic_path", &request.uploaded_heic_path)?;
    require_non_empty_path("icloudpd_download_path", &request.icloudpd_download_path)?;

    match fs::symlink_metadata(&request.icloudpd_download_path) {
        Ok(metadata) => {
            let destination_identity = inspect_existing_metadata(
                "icloudpd_download_path",
                &request.icloudpd_download_path,
                metadata,
            )?;
            require_identity(
                "uploaded_heic_sha256",
                "size_bytes",
                &request.uploaded_heic_sha256,
                request.size_bytes,
                &destination_identity,
            )?;
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let source_identity =
                inspect_regular_file("uploaded_heic_path", &request.uploaded_heic_path)?;
            require_identity(
                "uploaded_heic_sha256",
                "size_bytes",
                &request.uploaded_heic_sha256,
                request.size_bytes,
                &source_identity,
            )?;
            copy_missing_destination(&request)?;
            let destination_identity =
                inspect_regular_file("icloudpd_download_path", &request.icloudpd_download_path)?;
            require_identity(
                "uploaded_heic_sha256",
                "size_bytes",
                &request.uploaded_heic_sha256,
                request.size_bytes,
                &destination_identity,
            )?;
        }
        Err(source) => {
            return Err(LocalMirrorError::Io {
                operation: "read metadata",
                path: request.icloudpd_download_path,
                source,
            });
        }
    }

    Ok(IcloudpdLocalMirrorProof {
        uploaded_heic_asset_id: request.uploaded_heic_asset_id,
        uploaded_heic_sha256: request.uploaded_heic_sha256,
        uploaded_heic_path: request.uploaded_heic_path,
        icloudpd_download_path: request.icloudpd_download_path,
        size_bytes: request.size_bytes,
    })
}

fn copy_missing_destination(request: &IcloudpdLocalMirrorRequest) -> Result<(), LocalMirrorError> {
    let parent = request
        .icloudpd_download_path
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = request
        .icloudpd_download_path
        .file_name()
        .filter(|name| !name.is_empty())
        .ok_or(LocalMirrorError::InvalidPath {
            field: "icloudpd_download_path",
            path: request.icloudpd_download_path.clone(),
            reason: "must include a file name",
        })?;
    let temp_path = parent.join(format!(
        ".{}.icloudpd-local-mirror.{}.tmp",
        file_name.to_string_lossy(),
        Uuid::new_v4()
    ));

    let result = (|| -> Result<(), LocalMirrorError> {
        let mut source =
            File::open(&request.uploaded_heic_path).map_err(|source| LocalMirrorError::Io {
                operation: "open source",
                path: request.uploaded_heic_path.clone(),
                source,
            })?;
        let mut temp_file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp_path)
            .map_err(|source| LocalMirrorError::Io {
                operation: "create temp mirror",
                path: temp_path.clone(),
                source,
            })?;
        io::copy(&mut source, &mut temp_file).map_err(|source| LocalMirrorError::Io {
            operation: "copy mirror",
            path: temp_path.clone(),
            source,
        })?;
        temp_file
            .sync_all()
            .map_err(|source| LocalMirrorError::Io {
                operation: "sync temp mirror",
                path: temp_path.clone(),
                source,
            })?;
        drop(temp_file);

        let temp_identity = inspect_regular_file("icloudpd_download_path", &temp_path)?;
        require_identity(
            "uploaded_heic_sha256",
            "size_bytes",
            &request.uploaded_heic_sha256,
            request.size_bytes,
            &temp_identity,
        )?;

        install_mirror_without_overwrite(request, &temp_path)?;
        let _ = fs::remove_file(&temp_path);
        Ok(())
    })();

    if result.is_err() {
        let _ = fs::remove_file(&temp_path);
    }
    result
}

/// A per-photo pull of one uploaded HEIC from iCloud into the exact path
/// iCloudPD would download it to. Bytes go to a create-new temp file in the
/// same directory; [`TargetedHeicPull::finish`] re-hashes the temp file and
/// installs it without overwriting anything. Dropping it unfinished removes
/// only its own temp file.
#[derive(Debug)]
pub struct TargetedHeicPull {
    temp_path: PathBuf,
    destination: PathBuf,
    file: Option<File>,
}

/// Start a targeted pull. Refuses if anything already exists at `destination`.
pub fn begin_targeted_heic_pull(destination: &Path) -> Result<TargetedHeicPull, LocalMirrorError> {
    require_non_empty_path("icloudpd_download_path", destination)?;
    match fs::symlink_metadata(destination) {
        Ok(_) => {
            return Err(LocalMirrorError::Io {
                operation: "start targeted pull (destination exists)",
                path: destination.to_path_buf(),
                source: io::Error::from(io::ErrorKind::AlreadyExists),
            });
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(source) => {
            return Err(LocalMirrorError::Io {
                operation: "read metadata",
                path: destination.to_path_buf(),
                source,
            });
        }
    }
    let parent = destination
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .ok_or(LocalMirrorError::InvalidPath {
            field: "icloudpd_download_path",
            path: destination.to_path_buf(),
            reason: "must include a parent directory",
        })?;
    let file_name = destination
        .file_name()
        .filter(|name| !name.is_empty())
        .ok_or(LocalMirrorError::InvalidPath {
            field: "icloudpd_download_path",
            path: destination.to_path_buf(),
            reason: "must include a file name",
        })?;
    let temp_path = parent.join(format!(
        ".{}.icloudpd-targeted-pull.{}.tmp",
        file_name.to_string_lossy(),
        Uuid::new_v4()
    ));
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temp_path)
        .map_err(|source| LocalMirrorError::Io {
            operation: "create targeted pull temp file",
            path: temp_path.clone(),
            source,
        })?;
    Ok(TargetedHeicPull {
        temp_path,
        destination: destination.to_path_buf(),
        file: Some(file),
    })
}

impl TargetedHeicPull {
    pub fn file(&mut self) -> &mut File {
        self.file
            .as_mut()
            .expect("targeted pull file is open until finish")
    }

    pub fn destination(&self) -> &Path {
        &self.destination
    }

    /// Re-hash the pulled bytes, then install them without overwriting.
    /// Returns true if this pull installed the file, false if an identical
    /// file was already there (iCloudPD got there first). A different file
    /// at the destination is an error and is left untouched.
    pub fn finish(
        mut self,
        uploaded_heic_asset_id: &str,
        expected_sha256: &str,
        expected_size_bytes: u64,
    ) -> Result<bool, LocalMirrorError> {
        drop(self.file.take());
        let temp_identity = inspect_regular_file("icloudpd_download_path", &self.temp_path)?;
        require_identity(
            "uploaded_heic_sha256",
            "size_bytes",
            expected_sha256,
            expected_size_bytes,
            &temp_identity,
        )?;
        let request = IcloudpdLocalMirrorRequest {
            uploaded_heic_asset_id: uploaded_heic_asset_id.to_string(),
            uploaded_heic_sha256: expected_sha256.to_string(),
            uploaded_heic_path: self.temp_path.clone(),
            size_bytes: expected_size_bytes,
            icloudpd_download_path: self.destination.clone(),
        };
        let existed_before = fs::symlink_metadata(&self.destination).is_ok();
        install_mirror_without_overwrite(&request, &self.temp_path)?;
        let destination_identity =
            inspect_regular_file("icloudpd_download_path", &self.destination)?;
        require_identity(
            "uploaded_heic_sha256",
            "size_bytes",
            expected_sha256,
            expected_size_bytes,
            &destination_identity,
        )?;
        Ok(!existed_before)
    }
}

impl Drop for TargetedHeicPull {
    fn drop(&mut self) {
        drop(self.file.take());
        // Only ever our own uniquely named temp file.
        let _ = fs::remove_file(&self.temp_path);
    }
}

fn install_mirror_without_overwrite(
    request: &IcloudpdLocalMirrorRequest,
    temp_path: &Path,
) -> Result<(), LocalMirrorError> {
    install_mirror_without_overwrite_with(request, temp_path, rename_without_overwrite)
}

fn install_mirror_without_overwrite_with<F>(
    request: &IcloudpdLocalMirrorRequest,
    temp_path: &Path,
    rename_without_overwrite_fn: F,
) -> Result<(), LocalMirrorError>
where
    F: FnOnce(&Path, &Path) -> io::Result<()>,
{
    match rename_without_overwrite_fn(temp_path, &request.icloudpd_download_path) {
        Ok(()) => return Ok(()),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => return Ok(()),
        Err(_) => {}
    }

    copy_temp_to_destination_without_overwrite(request, temp_path)
}

fn copy_temp_to_destination_without_overwrite(
    request: &IcloudpdLocalMirrorRequest,
    temp_path: &Path,
) -> Result<(), LocalMirrorError> {
    let mut source = File::open(temp_path).map_err(|source| LocalMirrorError::Io {
        operation: "open verified temp mirror",
        path: temp_path.to_path_buf(),
        source,
    })?;
    let mut destination = match OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&request.icloudpd_download_path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => return Ok(()),
        Err(source) => {
            return Err(LocalMirrorError::Io {
                operation: "create destination mirror without overwrite",
                path: request.icloudpd_download_path.clone(),
                source,
            });
        }
    };

    let result = (|| -> Result<(), LocalMirrorError> {
        io::copy(&mut source, &mut destination).map_err(|source| LocalMirrorError::Io {
            operation: "copy destination mirror",
            path: request.icloudpd_download_path.clone(),
            source,
        })?;
        destination
            .sync_all()
            .map_err(|source| LocalMirrorError::Io {
                operation: "sync destination mirror",
                path: request.icloudpd_download_path.clone(),
                source,
            })?;
        drop(destination);

        let destination_identity =
            inspect_regular_file("icloudpd_download_path", &request.icloudpd_download_path)?;
        require_identity(
            "uploaded_heic_sha256",
            "size_bytes",
            &request.uploaded_heic_sha256,
            request.size_bytes,
            &destination_identity,
        )
    })();

    if result.is_err() {
        let _ = fs::remove_file(&request.icloudpd_download_path);
    }
    result
}

#[cfg(target_os = "macos")]
fn rename_without_overwrite(from: &Path, to: &Path) -> io::Result<()> {
    let from = path_cstring(from)?;
    let to = path_cstring(to)?;
    let result = unsafe {
        libc::renameatx_np(
            libc::AT_FDCWD,
            from.as_ptr(),
            libc::AT_FDCWD,
            to.as_ptr(),
            libc::RENAME_EXCL,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(target_os = "linux")]
fn rename_without_overwrite(from: &Path, to: &Path) -> io::Result<()> {
    let from = path_cstring(from)?;
    let to = path_cstring(to)?;
    let result = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            from.as_ptr(),
            libc::AT_FDCWD,
            to.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn rename_without_overwrite(_from: &Path, _to: &Path) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "rename without overwrite is not supported on this platform",
    ))
}

#[cfg(unix)]
fn path_cstring(path: &Path) -> io::Result<CString> {
    CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL byte"))
}

fn inspect_regular_file(
    field: &'static str,
    path: &Path,
) -> Result<FileIdentity, LocalMirrorError> {
    let metadata = fs::symlink_metadata(path).map_err(|source| LocalMirrorError::Io {
        operation: "read metadata",
        path: path.to_path_buf(),
        source,
    })?;
    inspect_existing_metadata(field, path, metadata)
}

fn inspect_existing_metadata(
    field: &'static str,
    path: &Path,
    metadata: Metadata,
) -> Result<FileIdentity, LocalMirrorError> {
    let file_type = metadata.file_type();
    if file_type.is_symlink() {
        return Err(LocalMirrorError::Symlink {
            field,
            path: path.to_path_buf(),
        });
    }
    if file_type.is_dir() {
        return Err(LocalMirrorError::Directory {
            field,
            path: path.to_path_buf(),
        });
    }
    if !file_type.is_file() {
        return Err(LocalMirrorError::NotRegularFile {
            field,
            path: path.to_path_buf(),
        });
    }

    Ok(FileIdentity {
        sha256: hash_file_sha256(path)?,
        size_bytes: metadata.len(),
    })
}

fn hash_file_sha256(path: &Path) -> Result<String, LocalMirrorError> {
    let mut file = File::open(path).map_err(|source| LocalMirrorError::Io {
        operation: "open for hash",
        path: path.to_path_buf(),
        source,
    })?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0_u8; HASH_BUFFER_BYTES];

    loop {
        let bytes_read = file
            .read(&mut buffer)
            .map_err(|source| LocalMirrorError::Io {
                operation: "read for hash",
                path: path.to_path_buf(),
                source,
            })?;
        if bytes_read == 0 {
            break;
        }
        hasher.update(&buffer[..bytes_read]);
    }

    Ok(format!("{:x}", hasher.finalize()))
}

fn require_identity(
    hash_field: &'static str,
    size_field: &'static str,
    expected_hash: &str,
    expected_size: u64,
    identity: &FileIdentity,
) -> Result<(), LocalMirrorError> {
    if identity.sha256 != expected_hash {
        return Err(LocalMirrorError::Mismatch {
            field: hash_field,
            expected: expected_hash.to_string(),
            actual: identity.sha256.clone(),
        });
    }
    if identity.size_bytes != expected_size {
        return Err(LocalMirrorError::Mismatch {
            field: size_field,
            expected: expected_size.to_string(),
            actual: identity.size_bytes.to_string(),
        });
    }
    Ok(())
}

fn require_non_empty_path(field: &'static str, path: &Path) -> Result<(), LocalMirrorError> {
    if path.as_os_str().is_empty() {
        return Err(LocalMirrorError::EmptyPath { field });
    }
    Ok(())
}

#[derive(Debug, Error)]
pub enum LocalMirrorError {
    #[error("iCloudPD local mirror field {field} is required")]
    EmptyPath { field: &'static str },
    #[error("iCloudPD local mirror field {field} path {path} is invalid: {reason}")]
    InvalidPath {
        field: &'static str,
        path: PathBuf,
        reason: &'static str,
    },
    #[error("iCloudPD local mirror field {field} path {path} is a symlink")]
    Symlink { field: &'static str, path: PathBuf },
    #[error("iCloudPD local mirror field {field} path {path} is a directory")]
    Directory { field: &'static str, path: PathBuf },
    #[error("iCloudPD local mirror field {field} path {path} is not a regular file")]
    NotRegularFile { field: &'static str, path: PathBuf },
    #[error("iCloudPD local mirror field {field} mismatch: expected {expected}, got {actual}")]
    Mismatch {
        field: &'static str,
        expected: String,
        actual: String,
    },
    #[error("failed to {operation} for iCloudPD local mirror at {path}: {source}")]
    Io {
        operation: &'static str,
        path: PathBuf,
        source: io::Error,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sha_hex(bytes: &[u8]) -> String {
        format!("{:x}", Sha256::digest(bytes))
    }

    #[test]
    fn targeted_pull_installs_exact_bytes_and_leaves_no_temp() {
        use std::io::Write;
        let tempdir = tempfile::tempdir().expect("tempdir");
        let destination = tempdir.path().join("asset-1.HEIC");
        let bytes = b"heic-from-icloud";
        let mut pull = begin_targeted_heic_pull(&destination).expect("pull starts");
        pull.file().write_all(bytes).unwrap();
        let installed = pull
            .finish("asset-1", &sha_hex(bytes), bytes.len() as u64)
            .expect("pull installs");
        assert!(installed);
        assert_eq!(fs::read(&destination).unwrap(), bytes);
        let names = fs::read_dir(tempdir.path()).unwrap().count();
        assert_eq!(names, 1, "only the installed HEIC remains");
    }

    #[test]
    fn targeted_pull_refuses_an_existing_destination_and_never_overwrites() {
        use std::io::Write;
        let tempdir = tempfile::tempdir().expect("tempdir");
        let destination = tempdir.path().join("asset-1.HEIC");
        fs::write(&destination, b"already-here").unwrap();
        assert!(begin_targeted_heic_pull(&destination).is_err());

        let other = tempdir.path().join("asset-2.HEIC");
        let mut pull = begin_targeted_heic_pull(&other).expect("pull starts");
        pull.file().write_all(b"pulled").unwrap();
        // iCloudPD writes a different file first: the pull must not replace it.
        fs::write(&other, b"different").unwrap();
        assert!(pull.finish("asset-2", &sha_hex(b"pulled"), 6).is_err());
        assert_eq!(fs::read(&other).unwrap(), b"different");
        assert_eq!(fs::read_dir(tempdir.path()).unwrap().count(), 2);
    }

    #[test]
    fn targeted_pull_with_wrong_bytes_installs_nothing() {
        use std::io::Write;
        let tempdir = tempfile::tempdir().expect("tempdir");
        let destination = tempdir.path().join("asset-1.HEIC");
        let mut pull = begin_targeted_heic_pull(&destination).expect("pull starts");
        pull.file().write_all(b"truncated").unwrap();
        assert!(pull.finish("asset-1", &sha_hex(b"expected"), 8).is_err());
        assert!(!destination.exists());
        assert_eq!(fs::read_dir(tempdir.path()).unwrap().count(), 0);
    }

    fn mirror_request(
        source_path: PathBuf,
        destination_path: PathBuf,
        bytes: &[u8],
    ) -> IcloudpdLocalMirrorRequest {
        IcloudpdLocalMirrorRequest {
            uploaded_heic_asset_id: "uploaded-heic-asset".to_string(),
            uploaded_heic_sha256: hash_file_sha256(&source_path).expect("hash should succeed"),
            uploaded_heic_path: source_path,
            size_bytes: bytes.len() as u64,
            icloudpd_download_path: destination_path,
        }
    }

    #[test]
    fn existing_verified_destination_succeeds_when_staging_file_is_missing() {
        let tempdir = tempfile::tempdir().expect("tempdir should be created");
        let uploaded_heic_path = tempdir.path().join("staging.HEIC");
        let destination_path = tempdir.path().join("downloaded.HEIC");
        let bytes = b"verified-heic-bytes";
        fs::write(&destination_path, bytes).expect("destination should be written");
        let request = IcloudpdLocalMirrorRequest {
            uploaded_heic_asset_id: "uploaded-heic-asset".to_string(),
            uploaded_heic_sha256: format!("{:x}", Sha256::digest(bytes)),
            uploaded_heic_path: uploaded_heic_path.clone(),
            size_bytes: bytes.len() as u64,
            icloudpd_download_path: destination_path.clone(),
        };

        let proof = ensure_icloudpd_local_mirror(request)
            .expect("existing verified destination should be accepted");

        assert_eq!(proof.uploaded_heic_path, uploaded_heic_path);
        assert_eq!(proof.icloudpd_download_path, destination_path);
    }

    #[test]
    fn existing_verified_destination_succeeds_when_staging_file_mismatches() {
        let tempdir = tempfile::tempdir().expect("tempdir should be created");
        let uploaded_heic_path = tempdir.path().join("staging.HEIC");
        let destination_path = tempdir.path().join("downloaded.HEIC");
        let bytes = b"verified-heic-bytes";
        fs::write(&uploaded_heic_path, b"stale staging bytes")
            .expect("staging file should be written");
        fs::write(&destination_path, bytes).expect("destination should be written");
        let request = IcloudpdLocalMirrorRequest {
            uploaded_heic_asset_id: "uploaded-heic-asset".to_string(),
            uploaded_heic_sha256: format!("{:x}", Sha256::digest(bytes)),
            uploaded_heic_path: uploaded_heic_path.clone(),
            size_bytes: bytes.len() as u64,
            icloudpd_download_path: destination_path.clone(),
        };

        let proof = ensure_icloudpd_local_mirror(request)
            .expect("existing verified destination should be accepted");

        assert_eq!(proof.uploaded_heic_path, uploaded_heic_path);
        assert_eq!(proof.icloudpd_download_path, destination_path);
    }

    #[test]
    fn mirror_install_falls_back_to_create_new_copy_when_rename_is_unsupported() {
        let tempdir = tempfile::tempdir().expect("tempdir should be created");
        let temp_path = tempdir.path().join(".asset.tmp");
        let destination_path = tempdir.path().join("asset.HEIC");
        let bytes = b"verified-heic-bytes";
        fs::write(&temp_path, bytes).expect("temp mirror should be written");
        let request = mirror_request(temp_path.clone(), destination_path.clone(), bytes);

        install_mirror_without_overwrite_with(&request, &temp_path, |_from, _to| {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "rename without overwrite is unsupported",
            ))
        })
        .expect("fallback copy should install mirror");

        assert_eq!(
            fs::read(&destination_path).expect("destination should be readable"),
            bytes
        );
        assert_eq!(
            fs::read(&temp_path).expect("temp mirror should remain for caller cleanup"),
            bytes
        );
    }

    #[test]
    fn mirror_install_fallback_does_not_overwrite_existing_destination() {
        let tempdir = tempfile::tempdir().expect("tempdir should be created");
        let temp_path = tempdir.path().join(".asset.tmp");
        let destination_path = tempdir.path().join("asset.HEIC");
        let bytes = b"verified-heic-bytes";
        let existing = b"existing-destination";
        fs::write(&temp_path, bytes).expect("temp mirror should be written");
        fs::write(&destination_path, existing).expect("existing destination should be written");
        let request = mirror_request(temp_path.clone(), destination_path.clone(), bytes);

        install_mirror_without_overwrite_with(&request, &temp_path, |_from, _to| {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "rename without overwrite is unsupported",
            ))
        })
        .expect("existing destination should be left for caller validation");

        assert_eq!(
            fs::read(&destination_path).expect("destination should be readable"),
            existing
        );
    }

    #[test]
    fn mirror_install_fallback_removes_created_destination_when_verification_fails() {
        let tempdir = tempfile::tempdir().expect("tempdir should be created");
        let temp_path = tempdir.path().join(".asset.tmp");
        let destination_path = tempdir.path().join("asset.HEIC");
        let bytes = b"verified-heic-bytes";
        fs::write(&temp_path, bytes).expect("temp mirror should be written");
        let mut request = mirror_request(temp_path.clone(), destination_path.clone(), bytes);
        request.uploaded_heic_sha256 = "not-the-temp-hash".to_string();

        let error = copy_temp_to_destination_without_overwrite(&request, &temp_path)
            .expect_err("mismatch should fail");

        assert!(matches!(error, LocalMirrorError::Mismatch { .. }));
        assert!(
            !destination_path.exists(),
            "failed fallback copy should not leave a destination file"
        );
    }

    #[test]
    fn existing_mismatched_destination_is_not_overwritten() {
        let tempdir = tempfile::tempdir().expect("tempdir should be created");
        let source_path = tempdir.path().join("staging.HEIC");
        let destination_path = tempdir.path().join("downloaded.HEIC");
        let source_bytes = b"verified-heic-bytes";
        let existing_bytes = b"mismatched-download";
        fs::write(&source_path, source_bytes).expect("source should be written");
        fs::write(&destination_path, existing_bytes).expect("destination should be written");
        let request = mirror_request(source_path, destination_path.clone(), source_bytes);

        let error = ensure_icloudpd_local_mirror(request)
            .expect_err("mismatched destination must fail closed");

        assert!(matches!(
            error,
            LocalMirrorError::Mismatch {
                field: "uploaded_heic_sha256",
                ..
            }
        ));
        assert_eq!(
            fs::read(&destination_path).expect("destination should remain readable"),
            existing_bytes
        );
    }

    #[test]
    fn existing_destination_directory_fails_closed() {
        let tempdir = tempfile::tempdir().expect("tempdir should be created");
        let source_path = tempdir.path().join("staging.HEIC");
        let destination_path = tempdir.path().join("downloaded.HEIC");
        let bytes = b"verified-heic-bytes";
        fs::write(&source_path, bytes).expect("source should be written");
        fs::create_dir(&destination_path).expect("destination directory should be created");
        let request = mirror_request(source_path, destination_path.clone(), bytes);

        let error = ensure_icloudpd_local_mirror(request)
            .expect_err("destination directory must fail closed");

        assert!(matches!(
            error,
            LocalMirrorError::Directory {
                field: "icloudpd_download_path",
                ..
            }
        ));
        assert!(destination_path.is_dir());
    }

    #[cfg(unix)]
    #[test]
    fn existing_destination_symlink_fails_closed() {
        let tempdir = tempfile::tempdir().expect("tempdir should be created");
        let source_path = tempdir.path().join("staging.HEIC");
        let target_path = tempdir.path().join("target.HEIC");
        let destination_path = tempdir.path().join("downloaded.HEIC");
        let bytes = b"verified-heic-bytes";
        fs::write(&source_path, bytes).expect("source should be written");
        fs::write(&target_path, b"target bytes").expect("target should be written");
        std::os::unix::fs::symlink(&target_path, &destination_path)
            .expect("destination symlink should be created");
        let request = mirror_request(source_path, destination_path.clone(), bytes);

        let error = ensure_icloudpd_local_mirror(request)
            .expect_err("destination symlink must fail closed");

        assert!(matches!(
            error,
            LocalMirrorError::Symlink {
                field: "icloudpd_download_path",
                ..
            }
        ));
        assert_eq!(
            fs::read(&target_path).expect("target should remain readable"),
            b"target bytes"
        );
    }
}
