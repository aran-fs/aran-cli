# aran-cli

> Website: **https://aran.ivjn.us** · GitHub: **https://github.com/aran-fs/aran-cli**

Cross-platform CLI & local cache client for **Aran MetaServer** (`aran-client`), distributed as a single self-contained npm package with zero dependencies, zero `postinstall` scripts, and no external `rclone` requirement.

## Quick Start (`npx`)

### 1. Download & decrypt from `cdn.ivjn.us` (no login required)

```bash
# Decrypt a local .Aran manifest using blocks from https://cdn.ivjn.us
npx aran-cli fetch ./video.mp4.Aran --cdn https://cdn.ivjn.us -o ./video.mp4

# Or download directly from a remote .Aran manifest URL
npx aran-cli fetch https://cdn.ivjn.us/path/to/demo.mp4.Aran --cdn https://cdn.ivjn.us -o ./demo.mp4
```

### 2. Login, upload & download files on MetaServer

```bash
# Login and sync cloud config from MetaServer
npx aran-cli login --server https://meta.ivjn.us --email you@example.com

# List files
npx aran-cli ls /

# Upload a local file (encrypts + deduplicates blocks + saves .Aran manifest)
npx aran-cli upload ./demo.mp4 /videos/demo.mp4

# Download & decrypt a remote file
npx aran-cli download /videos/demo.mp4 ./demo.mp4
```

### 3. System tray, local WebDAV & drive mount

```bash
# Start system tray + local Web UI (default when no args are given)
npx aran-cli

# Start local cached WebDAV / SMB2 / NFSv3 + Web UI
npx aran-cli serve

# Mount as a local drive (Windows: native WinFsp / WebClient; macOS: mount_webdav; Linux: davfs2 / gio / rclone)
npx aran-cli mount --mount X: --driver winfsp

# Check or install WinFsp on Windows
npx aran-cli winfsp status
npx aran-cli winfsp install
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
