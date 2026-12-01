# icloudpd-optimizer

Download iCloud Photos with the official iCloud Photos Downloader, then make
smaller HEVC copies of eligible videos on your own storage. The optimizer also
includes tools for verifying RAW archives and recovering existing installations.

## 1. Install

Use Cargo to install the optimizer once you have Rust 1.95 or newer.
[Rust and Cargo setup](https://rustup.rs/)

```sh
cargo install --git https://github.com/bytware-alpha/icloudpd-optimizer --locked
```

If you already have a checkout, you can run `cargo install --path . --locked`
from its root. Make sure Cargo's binary directory (normally `~/.cargo/bin`) is
on your `PATH`.

Download the two executables for your platform from the
[official iCloudPD v1.35.0 release](https://github.com/icloud-photos-downloader/icloud_photos_downloader/releases/tag/v1.35.0).
Install them on your `PATH` as `icloudpd` and `icloud`. For example, on an
Apple silicon Mac, open a terminal in the directory where you saved the files
and install them with the commands below.

```sh
mkdir -p "$HOME/.local/bin"
install -m 755 icloudpd-1.35.0-macos-arm64 "$HOME/.local/bin/icloudpd"
install -m 755 icloud-1.35.0-macos-arm64 "$HOME/.local/bin/icloud"
export PATH="$HOME/.local/bin:$PATH"
icloudpd-optimizer icloudpd --version
icloudpd-optimizer icloud --help
```

On Intel Macs choose the `macos-amd64` assets. On Linux choose the
`linux-amd64` or `linux-arm64` assets for your CPU and use the same installed
names. Alpine uses the corresponding `linux-musl` assets. See the
[upstream install guide](https://icloud-photos-downloader.github.io/icloud_photos_downloader/install.html)
for platform details, including macOS Gatekeeper prompts.

## 2. Sign in with MFA

Set `APPLE_ID` to the email address you use for iCloud. Run this in an
interactive terminal. Keep the cookie directory private.

```sh
APPLE_ID='you@example.com'
COOKIE_DIR="$HOME/.config/icloudpd/cookies"
mkdir -p -m 700 "$COOKIE_DIR"

icloudpd-optimizer icloudpd --username "$APPLE_ID" \
  --cookie-directory "$COOKIE_DIR" --auth-only
```

Enter your Apple account password when prompted, then enter the verification
code from your trusted device if Apple asks for one. Reuse the same cookie
directory for subsequent downloads. If you use Advanced Data Protection or a
security key, see the [upstream authentication guide](https://icloud-photos-downloader.github.io/icloud_photos_downloader/authentication.html).

The first word after `icloudpd-optimizer` selects the upstream executable.
Use `icloudpd` for downloads and sign-in. Use `icloud` for upstream keyring
management. Both selectors pass through the arguments that follow them.

## 3. Download your first files

This example requests up to 10 recent items in upstream Copy mode. It leaves
your iCloud library intact.

```sh
DOWNLOAD_DIR="$HOME/Pictures/iCloud-Downloads"
mkdir -p "$DOWNLOAD_DIR"

icloudpd-optimizer icloudpd --username "$APPLE_ID" \
  --cookie-directory "$COOKIE_DIR" --directory "$DOWNLOAD_DIR" --recent 10
```

Check the downloaded files. When you're ready for the full download, repeat
the command without `--recent 10`. The wrapper preserves upstream option
behavior, including options that delete files. Leave `--auto-delete`,
`--keep-icloud-recent-days`, `--delete-after-download`, and `--delete-list`
out of a Copy-mode run.

## Compress a local video

Install FFmpeg and make sure both `ffmpeg` and `ffprobe` are on your `PATH`.
[Download FFmpeg](https://ffmpeg.org/download.html)

Run the command on a local H.264 MOV or MP4 with a fresh output filename ending
in `.mov` or `.mp4`.

```sh
icloudpd-optimizer video compress --input clip.mov --output clip-hevc.mp4
```

The initial command handles ordinary 8-bit, progressive SDR video with one
video stream and optional AAC audio. It keeps the input file. The JSON result
reports whether it produced a smaller HEVC copy or skipped the input. For a
compressed result it includes input and output byte counts, SHA-256 hashes,
and the encoder used. Open the copy and check playback before using it.

## Switch an existing iCloudPD setup

1. Stop the existing download job before switching commands. Keep its photo
   folder and its existing iCloudPD cookie directory.
2. Install the optimizer and the pinned executables, then prefix your existing
   official `icloudpd` command with `icloudpd-optimizer`. Keep the same
   `--directory`, `--cookie-directory`, account, and folder layout options.
   If you previously used the native default cookie directory, keep using
   `~/.pyicloud`. For an official container, mount its existing cookie and
   media directories as before and use the same in-container paths.
3. Check sign-in with `--auth-only`, then run a bounded Copy-mode download
   before restarting your schedule. A session that Apple has expired needs
   authentication again.

If you use the community [boredazfcuk/docker-icloudpd](https://github.com/boredazfcuk/docker-icloudpd)
image, keep its downloader, schedule, and `/config` volume in place. Run the
optimizer separately on its downloaded media. A companion container can mount
that media read-only and write to a separate output mount. The community
image remains a separate upstream distribution.

## Build the official-image variant

The official-image variant preserves the upstream `icloudpd` and `icloud`
selectors. On Apple silicon, build it from a checkout with Apple `container`.

```sh
container build --tag icloudpd-optimizer:local --file container/Containerfile.official .
container run --rm icloudpd-optimizer:local icloudpd --version
container run --rm icloudpd-optimizer:local icloud --help
```

On Linux, use the same commands with `podman` in place of `container`. For an
interactive first login on Linux, mount a private session directory at
`/config`. Keep that mount for later runs.

```sh
mkdir -p -m 700 "$PWD/icloudpd-config"
podman run --rm -it -v "$PWD/icloudpd-config:/config" icloudpd-optimizer:local \
  icloudpd --username "$APPLE_ID" --cookie-directory /config --auth-only
```

For a first container download, reuse the session mount and add a media mount
for a bounded download.

```sh
mkdir -p "$PWD/Photos"
podman run --rm -it \
  -v "$PWD/icloudpd-config:/config" -v "$PWD/Photos:/data" icloudpd-optimizer:local \
  icloudpd --username "$APPLE_ID" --cookie-directory /config \
  --directory /data --recent 10
```

To use the same image alongside a community downloader, set `DOWNLOAD_DIR`
to its host download folder. Use a relative filename from that folder in
place of `clip.mov`. The optimizer needs no cookie mount for local compression.

```sh
mkdir -p "$PWD/compressed"
podman run --rm --entrypoint /usr/local/bin/icloudpd-optimizer \
  -v "$DOWNLOAD_DIR:/media:ro" -v "$PWD/compressed:/out" icloudpd-optimizer:local \
  video compress --input /media/clip.mov --output /out/clip-hevc.mp4
```

## Archive and recovery

The [archive and recovery reference](docs/archive-and-recovery.md) covers RAW
archive proof, manifest migration, the monitor, experimental RAW cloud
operations, and the macOS dashboard with SMB and Keychain authorization.

Cloud replacement remains experimental. The public video workflow ends with
a local copy.

See [CONTRIBUTING.md](CONTRIBUTING.md) for development and [LICENSE](LICENSE)
for the MIT license.
