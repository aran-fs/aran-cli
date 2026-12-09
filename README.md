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

```bash
# Start system tray + local Web UI
npx aran-cli

# Login & sync cloud configuration
npx aran-cli login --server https://meta.ivjn.us --email you@example.com

# Run local cached WebDAV / SMB2 / NFSv3 + Web UI
npx aran-cli serve

# Mount as a local drive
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
