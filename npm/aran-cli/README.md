# aran-cli

Cross-platform CLI & local cache client for **Aran MetaServer** (`aran-client`), distributed via npm `optionalDependencies` with zero `postinstall` scripts and no external `rclone` requirement.

## Quick Start (`npx`)

```bash
# Start system tray + local Web UI (default when no args are given)
npx aran-cli

# Show version / help
npx aran-cli --version
npx aran-cli help

# Login and sync cloud config from MetaServer
npx aran-cli login --server https://meta.ivjn.us --email you@example.com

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

## Supported Platforms

Prebuilt native Go binaries are automatically selected by npm via `optionalDependencies`:

- `@aran-fs/cli-win32-x64` (Windows x64 — native WinFsp, SMB2/3, NFSv3, WebDAV, P2P, System Tray)
- `@aran-fs/cli-win32-arm64` (Windows ARM64)
- `@aran-fs/cli-darwin-arm64` (macOS Apple Silicon)
- `@aran-fs/cli-darwin-x64` (macOS Intel)
- `@aran-fs/cli-linux-x64` (Linux x64, static binary — works on glibc & musl)
- `@aran-fs/cli-linux-arm64` (Linux ARM64, static binary)

## Programmatic Usage (Node.js / TypeScript)

```ts
import { getBinaryPath, runAranClient } from "aran-cli";

console.log("Binary:", getBinaryPath());
const code = await runAranClient(["--version"]);
```

## Environment Variables

- `ARAN_CLIENT_BINARY`: Override the resolved binary path with a custom local `aran-client` executable.
