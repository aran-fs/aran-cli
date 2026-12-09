# aran-cli

Cross-platform local caching client for **Aran MetaServer** (`aran-client`), powered by [aran-core](https://github.com/aran-fs/aran-core) and distributed as a single self-contained **`npx aran-cli`** npm package with zero dependencies, zero `postinstall` scripts, and no external `rclone` requirement.

## Highlights

- **Zero-install single-package `npx` launch**: Prebuilt Go binaries for `win32-x64`, `win32-arm64`, `darwin-arm64`, `darwin-x64`, `linux-x64`, and `linux-arm64` are bundled directly inside the single `aran-cli` package.
- **Native mounting without `rclone`**:
  - **Windows**: Native WinFsp direct mount (`go-winfsp`, no 50 MB WebClient limit, smooth GB-scale video seeking) + guided WinFsp installer.
  - **macOS**: Native `mount_webdav` / built-in NFSv3 / built-in SMB2/3.
  - **Linux**: Built-in NFSv3 / `davfs2` / `gio` / optional `rclone`.
- **Multi-protocol local server**: Local WebDAV (decrypted `/` & raw `/raw/` + Range 206), built-in SMB2/3, built-in NFSv3, and local Web UI (`/_ui/`).
- **Tiered block cache & P2P acceleration**: Memory + disk LRU block cache, P2P UDP swarm racing against HTTP/CDN, and rate-limited local-cache seeding.
- **Resident system tray**: One-click mount/unmount, Web UI launch, cloud config sync, and cache cleanup.

## Quick Start

### Via `npx` (Node.js >= 18)

Two packages are available on npm:
- **`aran-cli`** — All-in-one self-contained package (~23 MB, works purely via npm / npmmirror with no GitHub access required)
- **`aran-cli-slim`** — Lightweight launcher (~4 KB, downloads only your platform's binary on first run from GitHub Releases with SHA-256 verification)

#### 1. Download & decrypt directly from `cdn.ivjn.us` (no login required)

```bash
# Decrypt a .Aran manifest (local file or URL) using blocks from https://cdn.ivjn.us
npx aran-cli fetch ./video.mp4.Aran --cdn https://cdn.ivjn.us -o ./video.mp4

# Or directly from a remote .Aran manifest URL (also works with `npx aran-cli-slim`)
npx aran-cli fetch https://cdn.ivjn.us/path/to/demo.mp4.Aran --cdn https://cdn.ivjn.us -o ./demo.mp4

# With explicit key or key_wrap password (if not embedded in manifest)
npx aran-cli fetch ./secret.zip.Aran --cdn https://cdn.ivjn.us --password "my-pass" -o ./secret.zip
```

#### 2. Login, list, upload & download files on MetaServer

```bash
# 1) Login and sync cloud configuration + block sources
npx aran-cli login --server https://meta.ivjn.us --email you@example.com

# 2) List remote directories & files
npx aran-cli ls /

# 3) Encrypt, deduplicate & upload a local file to your vault
npx aran-cli upload ./demo.mp4 /videos/demo.mp4

# 4) Download & decrypt a file from your vault (uses local cache -> P2P -> CDN/BlockServer)
npx aran-cli download /videos/demo.mp4 ./demo-downloaded.mp4

# 5) Or run system tray / local WebDAV / mount as a local drive
npx aran-cli
npx aran-cli serve
npx aran-cli mount --mount X: --driver winfsp
```

### Build from Source (Go >= 1.24)

```bash
go build -o aran-cli ./cmd/aran-cli
./aran-cli --version
```

### Build & Verify npm Packages Locally

```bash
# Build TS launcher + cross-compile all 6 Go binaries into npm/aran-cli/binaries/
node npm/scripts/build.mjs

# End-to-end local npm pack + install + npx smoke test
node npm/scripts/verify.mjs

# Dry-run npm publish
node npm/scripts/publish.mjs --dry-run
```

## License

[MIT](LICENSE)
