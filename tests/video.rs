use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};

use serde_json::Value;
use sha2::{Digest, Sha256};

fn ffmpeg_available() -> bool {
    ["ffmpeg", "ffprobe"].iter().all(|tool| {
        Command::new(tool)
            .arg("-version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|status| status.success())
    })
}

fn make_clip(path: &Path, live_photo: bool) {
    let mut command = Command::new("ffmpeg");
    command.args([
        "-nostdin",
        "-v",
        "error",
        "-f",
        "lavfi",
        "-i",
        "testsrc2=size=640x360:rate=30",
        "-f",
        "lavfi",
        "-i",
        "sine=sample_rate=48000",
        "-t",
        "2",
        "-c:v",
        "libx264",
        "-pix_fmt",
        "yuv420p",
        "-preset",
        "ultrafast",
        "-crf",
        "8",
        "-colorspace",
        "bt709",
        "-color_primaries",
        "bt709",
        "-color_trc",
        "bt709",
        "-color_range",
        "tv",
        "-c:a",
        "aac",
        "-movflags",
        "+faststart+use_metadata_tags",
        "-metadata",
        "com.apple.quicktime.creationdate=2026-01-01T10:00:00+00:00",
    ]);
    if live_photo {
        command.args([
            "-metadata",
            "com.apple.quicktime.content.identifier=fixture",
        ]);
    }
    let result = command.arg(path).output().unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
}

fn compress(input: &Path, output: &Path) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_icloudpd-optimizer"))
        .args(["video", "compress", "--input"])
        .arg(input)
        .arg("--output")
        .arg(output)
        .output()
        .unwrap()
}

fn report(input: &Path, output: &Path) -> Value {
    let result = compress(input, output);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    serde_json::from_slice(&result.stdout).unwrap()
}

#[test]
fn existing_output_and_input_aliases_are_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("input.mov");
    let output = dir.path().join("output.mov");
    fs::write(&input, b"source").unwrap();
    fs::hard_link(&input, &output).unwrap();

    for target in [&input, &output] {
        let result = compress(&input, target);
        assert!(!result.status.success());
        assert!(String::from_utf8_lossy(&result.stderr).contains("output already exists"));
        assert_eq!(fs::read(target).unwrap(), b"source");
    }
}

#[test]
fn compresses_a_standalone_clip_and_skips_existing_hevc() {
    if !ffmpeg_available() {
        eprintln!("ffmpeg and ffprobe are required for this test");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("a clip.mov");
    let output = dir.path().join("optimized.mov");
    let third = dir.path().join("not-needed.mp4");
    make_clip(&input, false);
    let original = fs::read(&input).unwrap();

    let result = report(&input, &output);
    assert_eq!(result["status"], "compressed", "{result}");
    assert_eq!(fs::read(&input).unwrap(), original);
    let compressed = fs::read(&output).unwrap();
    assert!(compressed.len() < original.len());
    for (key, bytes) in [("input", original), ("output", compressed)] {
        assert_eq!(result[key]["bytes"], bytes.len());
        assert_eq!(
            result[key]["sha256"],
            format!("{:x}", Sha256::digest(&bytes))
        );
    }

    let skip = report(&output, &third);
    assert_eq!(skip["status"], "skipped");
    assert_eq!(skip["reason"], "already_efficient_codec");
    assert!(!third.exists());
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 2);
}

#[test]
fn skips_a_live_photo_companion() {
    if !ffmpeg_available() {
        eprintln!("ffmpeg and ffprobe are required for this test");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("paired.mov");
    let output = dir.path().join("must-not-exist.mov");
    make_clip(&input, true);
    let result = report(&input, &output);
    assert_eq!(result["status"], "skipped");
    assert_eq!(result["reason"], "unsupported_metadata");
    assert!(!output.exists());
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
}

#[test]
fn truncated_source_never_publishes_a_candidate() {
    if !ffmpeg_available() {
        eprintln!("ffmpeg and ffprobe are required for this test");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("truncated.mov");
    let output = dir.path().join("must-not-exist.mov");
    make_clip(&input, false);
    let mut bytes = fs::read(&input).unwrap();
    bytes.truncate(bytes.len() / 2);
    fs::write(&input, &bytes).unwrap();

    let result = compress(&input, &output);
    assert!(!result.status.success());
    assert_eq!(fs::read(&input).unwrap(), bytes);
    assert!(!output.exists());
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
}
