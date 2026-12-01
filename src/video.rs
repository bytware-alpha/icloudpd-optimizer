//! Local compression for standalone SDR clips.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::Instant;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

#[derive(Debug, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum VideoOutcome {
    Compressed {
        encoder: &'static str,
        input: VideoFile,
        output: VideoFile,
    },
    Skipped {
        reason: &'static str,
    },
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct VideoFile {
    pub bytes: u64,
    pub sha256: String,
}

#[derive(Debug, Error)]
pub enum VideoError {
    #[error("video file operation failed: {0}")]
    Io(#[from] io::Error),
    #[error("output must end in .mov or .mp4")]
    OutputFormat,
    #[error("output already exists: {0}")]
    OutputExists(PathBuf),
    #[error("input must be a regular file")]
    InputFile,
    #[error("input changed during compression")]
    InputChanged,
    #[error("could not start {tool}: {source}")]
    Spawn {
        tool: &'static str,
        source: io::Error,
    },
    #[error("{stage} failed: {diagnostic}")]
    Media {
        stage: &'static str,
        diagnostic: String,
    },
    #[error("could not read video metadata: {0}")]
    Probe(#[from] serde_json::Error),
    #[error("no working FFmpeg HEVC encoder (hardware or libx265)")]
    NoEncoder,
    #[error("compressed video verification failed: {0}")]
    Verification(&'static str),
}

#[derive(Deserialize)]
struct Media {
    streams: Vec<Stream>,
    format: Format,
    #[serde(default)]
    chapters: Vec<serde_json::Value>,
}

#[derive(Deserialize)]
struct Format {
    duration: Option<String>,
    #[serde(default)]
    tags: BTreeMap<String, String>,
}

#[derive(Deserialize)]
struct Stream {
    codec_type: String,
    codec_name: Option<String>,
    codec_tag_string: Option<String>,
    width: Option<u32>,
    height: Option<u32>,
    pix_fmt: Option<String>,
    field_order: Option<String>,
    sample_aspect_ratio: Option<String>,
    color_range: Option<String>,
    color_space: Option<String>,
    color_transfer: Option<String>,
    color_primaries: Option<String>,
    #[serde(default)]
    closed_captions: u8,
    #[serde(default)]
    film_grain: u8,
    start_time: Option<String>,
    duration: Option<String>,
    nb_read_frames: Option<String>,
    sample_rate: Option<String>,
    channels: Option<u8>,
    #[serde(default)]
    side_data_list: Vec<serde_json::Value>,
    #[serde(default)]
    disposition: BTreeMap<String, u8>,
    #[serde(default)]
    tags: BTreeMap<String, String>,
}

impl Media {
    fn standalone_streams(&self) -> Option<(&Stream, Option<&Stream>)> {
        let mut videos = self.streams.iter().filter(|s| s.codec_type == "video");
        let video = videos.next()?;
        let mut audios = self.streams.iter().filter(|s| s.codec_type == "audio");
        let audio = audios.next();
        let supported = videos.next().is_none()
            && self.streams.len() == 1 + usize::from(audio.is_some())
            && self.chapters.is_empty()
            && self.streams.iter().all(|stream| {
                stream.side_data_list.is_empty()
                    && stream.closed_captions == 0
                    && stream.film_grain == 0
                    && stream
                        .disposition
                        .iter()
                        .all(|(key, value)| key == "default" || *value == 0)
            })
            && audio.is_none_or(|s| {
                s.codec_name.as_deref() == Some("aac")
                    && s.sample_rate.is_some()
                    && matches!(s.channels, Some(1 | 2))
            });
        supported.then_some((video, audio))
    }

    fn ineligible_reason(&self) -> Option<&'static str> {
        let Some((video, _)) = self.standalone_streams() else {
            return Some("unsupported_tracks_or_side_data");
        };
        if matches!(video.codec_name.as_deref(), Some("hevc" | "av1")) {
            return Some("already_efficient_codec");
        }
        if video.codec_name.as_deref() != Some("h264")
            || video.pix_fmt.as_deref() != Some("yuv420p")
            || video.field_order.as_deref() != Some("progressive")
            || !square_pixels(video)
            || !sdr(video)
            || !supported_dimensions(video)
        {
            return Some("unsupported_video");
        }
        if self.format.tags.keys().any(|tag| {
            let tag = tag.to_ascii_lowercase();
            (tag.starts_with("com.apple.quicktime.")
                && !matches!(
                    tag.as_str(),
                    "com.apple.quicktime.creationdate"
                        | "com.apple.quicktime.location.iso6709"
                        | "com.apple.quicktime.location.accuracy.horizontal"
                        | "com.apple.quicktime.make"
                        | "com.apple.quicktime.model"
                        | "com.apple.quicktime.software"
                ))
                || tag.contains("content.identifier")
                || tag.contains("still-image")
                || tag.contains("slow-motion")
                || tag.contains("cinematic")
        }) || self.streams.iter().any(|stream| {
            stream.tags.keys().any(|tag| {
                !matches!(
                    tag.as_str(),
                    "language" | "handler_name" | "vendor_id" | "encoder"
                )
            })
        }) {
            return Some("unsupported_metadata");
        }
        None
    }
}

fn square_pixels(stream: &Stream) -> bool {
    matches!(
        stream.sample_aspect_ratio.as_deref(),
        None | Some("1:1" | "0:1")
    )
}

fn sdr(stream: &Stream) -> bool {
    matches!(stream.color_range.as_deref(), None | Some("tv"))
        && matches!(
            stream.color_space.as_deref(),
            None | Some("bt709" | "smpte170m" | "bt470bg")
        )
        && matches!(
            stream.color_transfer.as_deref(),
            None | Some("bt709" | "smpte170m" | "gamma28")
        )
        && matches!(
            stream.color_primaries.as_deref(),
            None | Some("bt709" | "smpte170m" | "bt470bg")
        )
}

fn supported_dimensions(video: &Stream) -> bool {
    let (Some(width), Some(height)) = (video.width, video.height) else {
        return false;
    };
    (16..=4096).contains(&width)
        && (16..=4096).contains(&height)
        && width * height <= 4096 * 2160
        && width.is_multiple_of(2)
        && height.is_multiple_of(2)
}

pub(crate) struct StagingDirectory(pub(crate) PathBuf);

impl StagingDirectory {
    pub(crate) fn new(parent: &Path) -> io::Result<Self> {
        let path = parent.join(format!(".video-compress-{}", Uuid::new_v4()));
        fs::DirBuilder::new().mode(0o700).create(&path)?;
        Ok(Self(path))
    }
}

impl Drop for StagingDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Encoder {
    name: &'static str,
    options: &'static [&'static str],
}

const SOFTWARE: Encoder = Encoder {
    name: "libx265",
    options: &["-preset", "fast", "-crf", "22"],
};
#[cfg(target_os = "macos")]
const HARDWARE: &[Encoder] = &[Encoder {
    name: "hevc_videotoolbox",
    options: &["-allow_sw", "0", "-q:v", "65"],
}];
#[cfg(not(target_os = "macos"))]
const HARDWARE: &[Encoder] = &[
    Encoder {
        name: "hevc_nvenc",
        options: &["-preset", "p4", "-rc", "vbr", "-cq", "23", "-b:v", "0"],
    },
    Encoder {
        name: "hevc_qsv",
        options: &["-preset", "fast", "-global_quality", "23"],
    },
];

impl Encoder {
    fn configure(&self, command: &mut Command) {
        command
            .args(["-c:v", self.name, "-pix_fmt", "yuv420p"])
            .args(self.options);
    }

    fn trial(&self, sample: &str) -> Result<bool, VideoError> {
        let mut command = ffmpeg();
        command.args(["-f", "lavfi", "-i", sample, "-frames:v", "24"]);
        self.configure(&mut command);
        let result = run_tool("ffmpeg", command.args(["-f", "null", "-"]))?;
        Ok(result.status.success())
    }
}

fn choose_encoder(width: u32, height: u32) -> Result<&'static Encoder, VideoError> {
    let sample = format!("testsrc2=size={width}x{height}:rate=30");
    let mut fastest = None;
    for encoder in HARDWARE {
        let start = Instant::now();
        if encoder.trial(&sample)? {
            let elapsed = start.elapsed();
            if fastest.is_none_or(|(_, best)| elapsed < best) {
                fastest = Some((encoder, elapsed));
            }
        }
    }
    if let Some((encoder, _)) = fastest {
        return Ok(encoder);
    }
    SOFTWARE
        .trial(&sample)?
        .then_some(&SOFTWARE)
        .ok_or(VideoError::NoEncoder)
}

pub fn compress(input: &Path, output: &Path) -> Result<VideoOutcome, VideoError> {
    let Some(output_format) = container(output) else {
        return Err(VideoError::OutputFormat);
    };
    let Some(_) = container(input) else {
        return Ok(skipped("unsupported_container"));
    };
    let output_name = output.file_name().ok_or(VideoError::OutputFormat)?;
    let parent = output
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
        .canonicalize()?;
    let output = parent.join(output_name);
    match fs::symlink_metadata(&output) {
        Ok(_) => return Err(VideoError::OutputExists(output)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    if !fs::symlink_metadata(input)?.is_file() {
        return Err(VideoError::InputFile);
    }
    let input = input.canonicalize()?;
    let source = probe(&input, false)?;
    if let Some(reason) = source.ineligible_reason() {
        return Ok(skipped(reason));
    }

    let staging = StagingDirectory::new(&parent)?;
    let snapshot = staging.0.join("input.mov");
    fs::copy(&input, &snapshot)?;
    let original = fingerprint(&snapshot)?;
    // FFmpeg reads a private snapshot. Repeat the eligibility check on those bytes.
    let source = probe(&snapshot, false)?;
    if let Some(reason) = source.ineligible_reason() {
        return Ok(skipped(reason));
    }
    let (video, _) = source
        .standalone_streams()
        .ok_or(VideoError::Verification("unsupported input tracks"))?;
    let encoder = choose_encoder(
        video
            .width
            .ok_or(VideoError::Verification("missing width"))?,
        video
            .height
            .ok_or(VideoError::Verification("missing height"))?,
    )?;

    let candidate = staging.0.join("output");
    encode(&snapshot, &candidate, output_format, encoder)?;
    if fs::metadata(&candidate)?.len() >= original.bytes {
        return Ok(skipped("output_not_smaller"));
    }
    verify(&snapshot, &candidate)?;
    let compressed = fingerprint(&candidate)?;
    File::open(&candidate)?.sync_all()?;
    if fingerprint(&input)? != original {
        return Err(VideoError::InputChanged);
    }
    // Hard-linking within one filesystem publishes verified bytes without a replace race.
    fs::hard_link(&candidate, &output).map_err(|error| {
        if error.kind() == io::ErrorKind::AlreadyExists {
            VideoError::OutputExists(output)
        } else {
            error.into()
        }
    })?;
    Ok(VideoOutcome::Compressed {
        encoder: encoder.name,
        input: original,
        output: compressed,
    })
}

fn skipped(reason: &'static str) -> VideoOutcome {
    VideoOutcome::Skipped { reason }
}

fn container(path: &Path) -> Option<&'static str> {
    let extension = path.extension()?.to_str()?;
    if extension.eq_ignore_ascii_case("mov") {
        Some("mov")
    } else if extension.eq_ignore_ascii_case("mp4") {
        Some("mp4")
    } else {
        None
    }
}

fn fingerprint(path: &Path) -> io::Result<VideoFile> {
    fingerprint_reader(File::open(path)?)
}

pub(crate) fn fingerprint_reader(mut reader: impl Read) -> io::Result<VideoFile> {
    let mut sha256 = Sha256::new();
    let bytes = io::copy(&mut reader, &mut sha256)?;
    Ok(VideoFile {
        bytes,
        sha256: format!("{:x}", sha256.finalize()),
    })
}

fn ffmpeg() -> Command {
    let mut command = Command::new("ffmpeg");
    command.args(["-nostdin", "-hide_banner", "-v", "error", "-xerror"]);
    command
}

fn run_tool(tool: &'static str, command: &mut Command) -> Result<Output, VideoError> {
    command
        .stdin(Stdio::null())
        .output()
        .map_err(|source| VideoError::Spawn { tool, source })
}

fn checked_output(
    output: Output,
    stage: &'static str,
    require_clean_stderr: bool,
) -> Result<Vec<u8>, VideoError> {
    if !output.status.success() || (require_clean_stderr && !output.stderr.is_empty()) {
        return Err(VideoError::Media {
            stage,
            diagnostic: String::from_utf8_lossy(&output.stderr).trim().to_string(),
        });
    }
    Ok(output.stdout)
}

fn probe(input: &Path, decode: bool) -> Result<Media, VideoError> {
    let mut command = Command::new("ffprobe");
    command.args([
        "-v",
        "error",
        "-protocol_whitelist",
        "file",
        "-f",
        "mov",
        "-show_format",
        "-show_streams",
        "-show_chapters",
        "-of",
        "json",
    ]);
    if decode {
        command.args(["-err_detect", "explode", "-count_frames"]);
    }
    let bytes = checked_output(
        run_tool("ffprobe", command.arg("-i").arg(input))?,
        if decode { "full decode" } else { "video probe" },
        true,
    )?;
    Ok(serde_json::from_slice(&bytes)?)
}

fn encode(input: &Path, output: &Path, format: &str, encoder: &Encoder) -> Result<(), VideoError> {
    let mut command = ffmpeg();
    command.args([
        "-n",
        "-copyts",
        "-start_at_zero",
        "-err_detect",
        "explode",
        "-noautorotate",
        "-protocol_whitelist",
        "file",
        "-f",
        "mov",
        "-i",
    ]);
    command.arg(input).args([
        "-map",
        "0:v:0",
        "-map",
        "0:a:0?",
        "-c:a",
        "copy",
        "-fps_mode",
        "passthrough",
        "-enc_time_base:v",
        "-1",
        "-tag:v",
        "hvc1",
        "-map_metadata",
        "0",
        "-movflags",
        "+faststart+use_metadata_tags",
    ]);
    encoder.configure(&mut command);
    checked_output(
        run_tool("ffmpeg", command.args(["-f", format]).arg(output))?,
        "HEVC encode",
        false,
    )?;
    Ok(())
}

fn verify(input: &Path, output: &Path) -> Result<(), VideoError> {
    let source = probe(input, true)?;
    let encoded = probe(output, true)?;
    let (source_video, source_audio) = source
        .standalone_streams()
        .ok_or(VideoError::Verification("input tracks changed"))?;
    let (output_video, output_audio) = encoded
        .standalone_streams()
        .ok_or(VideoError::Verification("unsupported output tracks"))?;

    if output_video.codec_name.as_deref() != Some("hevc")
        || output_video.codec_tag_string.as_deref() != Some("hvc1")
        || output_video.pix_fmt.as_deref() != Some("yuv420p")
        || source_video.width != output_video.width
        || source_video.height != output_video.height
        || !square_pixels(output_video)
        || !sdr(output_video)
        || !preserved_color(source_video, output_video)
        || !preserved_track_metadata(source_video, output_video)
        || !matching_timing(source_video, output_video)
        || !approximately_equal(&source.format.duration, &encoded.format.duration)
    {
        return Err(VideoError::Verification("video format or playback changed"));
    }
    match (source_audio, output_audio) {
        (None, None) => {}
        (Some(source), Some(encoded))
            if source.channels == encoded.channels
                && source.sample_rate == encoded.sample_rate
                && preserved_track_metadata(source, encoded)
                && matching_timing(source, encoded)
                && audio_hash(input)? == audio_hash(output)? => {}
        _ => return Err(VideoError::Verification("audio track changed")),
    }

    for (key, value) in &source.format.tags {
        // Container and encoder identifiers are regenerated during muxing.
        if !matches!(
            key.as_str(),
            "major_brand" | "minor_version" | "compatible_brands" | "encoder"
        ) && encoded.format.tags.get(key) != Some(value)
        {
            return Err(VideoError::Verification("container metadata changed"));
        }
    }
    Ok(())
}

fn preserved_track_metadata(input: &Stream, output: &Stream) -> bool {
    ["language", "handler_name"].into_iter().all(|key| {
        input
            .tags
            .get(key)
            .is_none_or(|value| output.tags.get(key) == Some(value))
    })
}

fn preserved_color(input: &Stream, output: &Stream) -> bool {
    [
        (&input.color_range, &output.color_range),
        (&input.color_space, &output.color_space),
        (&input.color_primaries, &output.color_primaries),
        (&input.color_transfer, &output.color_transfer),
    ]
    .into_iter()
    .all(|(input, output)| input.is_none() || input == output)
}

fn matching_timing(input: &Stream, output: &Stream) -> bool {
    input
        .nb_read_frames
        .as_deref()
        .and_then(|count| count.parse::<u64>().ok())
        .is_some_and(|count| count > 0)
        && input.nb_read_frames == output.nb_read_frames
        && approximately_equal(&input.start_time, &output.start_time)
        && approximately_equal(&input.duration, &output.duration)
}

fn approximately_equal(input: &Option<String>, output: &Option<String>) -> bool {
    let parse = |value: &Option<String>| value.as_deref()?.parse::<f64>().ok();
    match (parse(input), parse(output)) {
        (Some(a), Some(b)) => (a - b).abs() <= 0.05,
        _ => false,
    }
}

fn audio_hash(input: &Path) -> Result<Vec<u8>, VideoError> {
    let mut command = ffmpeg();
    command
        .args(["-protocol_whitelist", "file", "-f", "mov", "-i"])
        .arg(input)
        .args([
            "-map", "0:a:0", "-c", "copy", "-f", "hash", "-hash", "sha256", "-",
        ]);
    checked_output(run_tool("ffmpeg", &mut command)?, "audio hash", true)
}
