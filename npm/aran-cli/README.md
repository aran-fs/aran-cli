# aran-cli

Cross-platform CLI & local cache client for **Aran MetaServer** (`aran-client`), distributed as a single self-contained npm package with zero dependencies, zero `postinstall` scripts, and no external `rclone` requirement.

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
