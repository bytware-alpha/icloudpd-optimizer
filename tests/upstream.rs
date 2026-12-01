#![cfg(unix)]

use std::ffi::OsString;
use std::fs;
use std::io::Write;
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::{Command, Stdio};

fn write_executable(dir: &Path, name: &str, script: &str) {
    let path = dir.join(name);
    fs::write(&path, script).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
}

fn optimizer(path: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_icloudpd-optimizer"));
    command.env("PATH", path);
    command
}

#[test]
fn forwards_arguments_environment_and_streams_for_both_upstream_commands() {
    let bin = tempfile::tempdir().unwrap();
    for name in ["icloudpd", "icloud"] {
        write_executable(
            bin.path(),
            name,
            r#"#!/bin/sh
IFS= read -r input
printf '%s\n' "${0##*/}" "$TEST_UPSTREAM_VALUE" "$input"
printf '<%s>\n' "$@"
printf 'upstream diagnostic\n' >&2
exit 43
"#,
        );
        let mut child = optimizer(bin.path())
            .args([
                name,
                "--help",
                "--library",
                "Shared Photos",
                "--library",
                "Other's Photos",
                "--",
                "",
            ])
            .arg(OsString::from_vec(vec![0xff]))
            .env("TEST_UPSTREAM_VALUE", "environment value")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(b"stdin line\n")
            .unwrap();
        let output = child.wait_with_output().unwrap();
        assert_eq!(output.status.code(), Some(43));
        let mut expected = format!(
            "{name}\nenvironment value\nstdin line\n<--help>\n<--library>\n<Shared Photos>\n<--library>\n<Other's Photos>\n<-->\n<>\n"
        )
        .into_bytes();
        expected.extend_from_slice(b"<\xff>\n");
        assert_eq!(output.stdout, expected);
        assert_eq!(output.stderr, b"upstream diagnostic\n");
    }
}

#[test]
fn upstream_signal_is_the_optimizer_process_signal() {
    let bin = tempfile::tempdir().unwrap();
    write_executable(bin.path(), "icloudpd", "#!/bin/sh\nkill -TERM \"$$\"\n");
    let output = optimizer(bin.path()).arg("icloudpd").output().unwrap();
    assert_eq!(output.status.signal(), Some(libc::SIGTERM));
}

#[test]
fn reports_missing_and_non_executable_upstream_commands() {
    let bin = tempfile::tempdir().unwrap();
    let missing = optimizer(bin.path()).arg("icloudpd").output().unwrap();
    assert_eq!(missing.status.code(), Some(127));
    assert!(String::from_utf8_lossy(&missing.stderr).contains("upstream icloudpd (v1.35.0)"));

    fs::write(bin.path().join("icloud"), "#!/bin/sh\n").unwrap();
    let denied = optimizer(bin.path()).arg("icloud").output().unwrap();
    assert_eq!(denied.status.code(), Some(126));
    assert!(String::from_utf8_lossy(&denied.stderr).contains("upstream icloud (v1.35.0)"));
}
