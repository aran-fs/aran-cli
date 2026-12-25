# aran-cli

> Website: **https://aran.ivjn.us** · GitHub: **https://github.com/aran-fs/aran-cli**

Cross-platform CLI & local cache client for **Aran MetaServer** (`aran-client`), distributed as a single self-contained npm package with zero dependencies, zero `postinstall` scripts, and no external `rclone` requirement.

## Quick Start (`npx`)

### 1. Download, decrypt & offline tools (no login required)

```bash
# Generate ML-KEM-768 keypair & encrypt offline with AES-GCM-DET
npx aran-cli keygen --kem ml-kem-768 --out-pub ./kem.pub --out-priv ./kem.priv
npx aran-cli encrypt ./video.mp4 --method AES-GCM-DET --kem-public-key-file ./kem.pub -o ./video.mp4.Aran
npx aran-cli inspect ./video.mp4.Aran
npx aran-cli verify ./video.mp4.Aran

# Pack small files & tails offline into shared 4MB blocks, inspect, compact, or unpack
npx aran-cli pack ./photos -o ./photos-aran --method AES-GCM-DET --strategy hybrid
npx aran-cli inspect ./photos-aran/thumb.jpg.Aran
npx aran-cli compact ./photos-aran --dry-run
npx aran-cli unpack ./photos-aran/thumb.jpg.Aran -o ./thumb-standalone.jpg.Aran

# Decrypt offline directly from local pool (auto-detects ./meta/ or pass --pool)
npx aran-cli decrypt ./video.mp4.Aran --kem-private-key-file ./kem.priv -o ./video-restored.mp4

# Decrypt online from CDN, HTTPS URL, or aran:// link
npx aran-cli fetch ./video.mp4.Aran --cdn https://cdn.ivjn.cn/meta -o ./video.mp4
npx aran-cli fetch aran://cdn.ivjn.cn/path/to/demo.mp4.Aran --kem-private-key-file ./kem.priv -o ./demo.mp4
```

### 2. Login, upload & download files on MetaServer

```bash
# Login and sync cloud config from MetaServer
npx aran-cli login --server https://meta.ivjn.us --email you@example.com

# List & manage remote directories/files
npx aran-cli ls /
npx aran-cli mkdir /videos
npx aran-cli mv /videos/old.mp4 /videos/demo.mp4
npx aran-cli rm /videos/tmp.txt

# Upload a local file (4-thread parallel encrypt + deduplicate + .Aran manifest)
npx aran-cli upload ./demo.mp4 /videos/demo.mp4 --method AES-GCM-DET

# Batch-upload a folder while packing small files & file tails into shared 4MB blocks
npx aran-cli upload --pack ./photos /photos --strategy hybrid

# Defragment under-utilized small files & tails in a remote folder (preview first with --dry-run)
npx aran-cli compact /photos --dry-run
npx aran-cli compact /photos

# Download & decrypt a remote file (default 4-thread parallel block download)
npx aran-cli download /videos/demo.mp4 ./demo.mp4

# Warm a file or folder recursively into local cache (or --mode cdn/both)
npx aran-cli warm /videos/ --mode local
```

### 3. System tray, local WebDAV / SMB2 / NFSv3, cache & autonomy

```bash
# Start system tray + local Web UI (default when no args are given)
npx aran-cli

# Start local cached WebDAV / SMB2 / NFSv3 + Web UI
npx aran-cli serve

# Mount as a local drive (Windows: native WinFsp / WebClient; macOS: mount_webdav; Linux: NFSv3 / davfs2 / gio / rclone)
npx aran-cli mount --mount X: --driver winfsp

# Check or install WinFsp on Windows
npx aran-cli winfsp status
npx aran-cli winfsp install

# Best-Effort Cache, Regional Autonomy & Opt-in Debug / Sentry
npx aran-cli cache policy --enabled true --target 80 --strategy head --head-blocks 2
npx aran-cli autonomy status
npx aran-cli debug status
```

## Global Install

```bash
npm install -g aran-cli
aran-cli tray
# `aran-client` alias is also installed:
aran-client status
```

## Bundled Platforms

Prebuilt native Go binaries for all major platforms are bundled directly inside `aran-cli`:

- Windows x64 & ARM64 (native WinFsp, SMB2/3, NFSv3, WebDAV, P2P, System Tray)
- macOS Apple Silicon (native menu bar tray) & Intel
- Linux x64 & ARM64 (static binaries — works on glibc & musl)

## Programmatic Usage (Node.js / TypeScript)

```ts
import { getBinaryPath, runAranClient } from "aran-cli";

console.log("Binary:", getBinaryPath());
const code = await runAranClient(["--version"]);
```

## Environment Variables

- `ARAN_CLIENT_BINARY`: Override the resolved binary path with a custom local `aran-client` executable.
- `ARAN_KEY` / `ARAN_PASSWORD` / `ARAN_KEM_PUBLIC_KEY` / `ARAN_KEM_PRIVATE_KEY`: Supply secrets out-of-band without exposing them on the command line (alongside `--password-file`, `--kem-public-key-file`, and `--kem-private-key-file`).
- `ARAN_TOKEN` / `ARAN_AUTH`: MetaServer API token / local HTTP Basic Auth credentials (`user:pass`).
- `ARAN_DEBUG` / `ARAN_DEBUG_LOG_FILE` / `ARAN_SENTRY_ENABLED` / `ARAN_SENTRY_DSN` / `ARAN_SENTRY_ENV`: Opt-in debug logging and Sentry error reporting (both disabled by default).
- `ARAN_ALLOW_NONLOOPBACK_NFS=1`: Explicitly allow unauthenticated NFSv3 on non-loopback addresses (trusted LAN only).
