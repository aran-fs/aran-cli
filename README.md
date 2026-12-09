<div align="center">

<a href="https://aran.ivjn.us">
  <img src="docs/banner.svg" alt="aran-cli — Cross-Platform .Aran Client, Drive Mount & Local Gateway" width="640" />
</a>

<br />

[![npm aran-cli](https://img.shields.io/npm/v/aran-cli?label=aran-cli)](https://www.npmjs.com/package/aran-cli)
[![npm aran-cli-slim](https://img.shields.io/npm/v/aran-cli-slim?label=aran-cli-slim)](https://www.npmjs.com/package/aran-cli-slim)
[![CI](https://github.com/aran-fs/aran-cli/actions/workflows/ci.yml/badge.svg)](https://github.com/aran-fs/aran-cli/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

</div>

> Official Website: **https://aran.ivjn.us** · Core Library: **[aran-fs/aran-core](https://github.com/aran-fs/aran-core)** · Cloud Console: **https://meta.ivjn.us**

Cross-platform local caching client for **Aran MetaServer** (`aran-client`), powered by [aran-core](https://github.com/aran-fs/aran-core) and distributed via **`npx aran-cli`** (all-in-one offline package) and **`npx aran-cli-slim`** (4.5 KB on-demand GitHub Releases launcher) with zero dependencies, zero `postinstall` scripts, and no external `rclone` requirement.

## Highlights

- **Two `npx` packages, zero runtime dependencies**:
  - **`aran-cli`** (~23 MB): Self-contained single npm package bundling all 6 platform binaries (`win32`/`darwin`/`linux` × `x64`/`arm64`) — works purely through npm / npmmirror without GitHub access.
  - **`aran-cli-slim`** (~4.5 KB): Lightweight launcher that downloads only your platform's binary on first run from GitHub Releases with **fail-closed `SHA256SUMS.txt` verification** and local caching (supports `ARAN_DOWNLOAD_BASE_URL` mirrors).
- **Native mounting without `rclone`**:
  - **Windows**: Native WinFsp direct mount (`go-winfsp`, no 50 MB WebClient limit, smooth GB-scale video seeking) + guided WinFsp installer.
  - **macOS**: Native `mount_webdav` / built-in NFSv3 / built-in SMB2/3 + native Apple Silicon menu bar tray.
  - **Linux**: Built-in NFSv3 / `davfs2` / `gio` / optional `rclone`.
- **Direct CLI file transfers**:
  - `fetch`: Decrypt & download `.Aran` files directly from `https://cdn.ivjn.us` (or any CDN/BlockServer) without logging in.
  - `ls` / `upload` / `download`: List, encrypt + deduplicate upload, and cached download against MetaServer after logging in.
- **Multi-protocol local server**: Local WebDAV (decrypted `/` & raw `/raw/` + Range 206), built-in SMB2/3, built-in NFSv3, P2P UDP swarm acceleration & seeding, and local Web UI (`/_ui/`).

---

## Quick Start (`npx`, Node.js >= 18)

### 1. Download & decrypt directly from `https://cdn.ivjn.us` (no login required)

```bash
# Decrypt a local .Aran manifest using ciphertext blocks from https://cdn.ivjn.us
npx aran-cli fetch ./demo.mp4.Aran --cdn https://cdn.ivjn.us -o ./demo.mp4

# Or download directly from a remote .Aran URL (also works with `npx aran-cli-slim`)
npx aran-cli-slim fetch https://cdn.ivjn.us/path/to/demo.mp4.Aran --cdn https://cdn.ivjn.us -o ./demo.mp4

# Password-protected (key_wrap) or explicit key:
npx aran-cli fetch ./secret.zip.Aran --cdn https://cdn.ivjn.us --password "your-password" -o ./secret.zip
```

### 2. Login, list, upload & download files on MetaServer

```bash
# 1) Login and sync cloud configuration + block sources
npx aran-cli login --server https://meta.ivjn.us --email you@example.com

# 2) List remote directories & files
npx aran-cli ls /

# 3) Encrypt, deduplicate & upload a local file to your vault
npx aran-cli upload ./demo.mp4 /videos/demo.mp4

# 4) Download & decrypt a file from your vault (local cache -> P2P -> CDN/BlockServer -> proxy)
npx aran-cli download /videos/demo.mp4 ./demo-downloaded.mp4

# Export/import raw .Aran manifest only:
npx aran-cli download /videos/demo.mp4 ./demo.mp4.Aran --raw
```

### 3. System tray, local WebDAV / SMB2 / NFSv3 & drive mount

```bash
# Start resident system tray + local Web UI (http://127.0.0.1:18080/_ui/)
npx aran-cli

# Mount as a local drive on Windows via native WinFsp (no rclone)
npx aran-cli mount --mount X: --driver winfsp
npx aran-cli winfsp install   # guided official WinFsp MSI installer if not present

# Headless server / NAS (non-loopback bindings require --auth user:pass)
npx aran-cli config set --smb true --nfs true --p2p true
npx aran-cli ui --no-open --listen 0.0.0.0:18080 --auth admin:strongpass
```

---

## Build from Source & Local Verification

```bash
# Build Go binary directly (Go >= 1.24)
go build -o aran-cli ./cmd/aran-cli
./aran-cli --version

# Build TS launchers + all 6 Go binaries into npm/aran-cli/binaries/ + SHA256SUMS
node npm/scripts/build.mjs

# End-to-end offline npm pack + install + npx smoke test (both aran-cli & aran-cli-slim)
node npm/scripts/verify.mjs
```

## Official Website

Source code for **https://aran.ivjn.us** lives in [`website/`](website/).

## License

[MIT](LICENSE)
