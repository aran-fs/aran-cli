# aran-cli-slim

> Website: **https://aran.ivjn.us** · GitHub: **https://github.com/aran-fs/aran-cli**

Lightweight (~4.5 KB) `npx` launcher for **Aran MetaServer** (`aran-client`). Downloads only your current platform's binary on first run from GitHub Releases with fail-closed SHA-256 verification and caches it locally for instant subsequent launches.

> Need an offline all-in-one package that works purely through npm / npmmirror without GitHub access? Use [`aran-cli`](https://www.npmjs.com/package/aran-cli) instead.

## Quick Start (`npx`)

### 1. Download & decrypt from `cdn.ivjn.us` (no login required)

```bash
npx aran-cli-slim fetch ./video.mp4.Aran --cdn https://cdn.ivjn.us -o ./video.mp4
npx aran-cli-slim fetch https://cdn.ivjn.us/path/to/demo.mp4.Aran --cdn https://cdn.ivjn.us -o ./demo.mp4
```

### 2. Login, upload & download files

```bash
npx aran-cli-slim login --server https://meta.ivjn.us --email you@example.com
npx aran-cli-slim ls /
npx aran-cli-slim upload ./demo.mp4 /videos/demo.mp4
npx aran-cli-slim download /videos/demo.mp4 ./demo.mp4
```

### 3. Tray, local WebDAV & mount

```bash
npx aran-cli-slim
npx aran-cli-slim serve
npx aran-cli-slim mount --mount X: --driver winfsp
```

## Environment Variables

- `ARAN_DOWNLOAD_BASE_URL`: Custom release mirror URL (default: `https://github.com/aran-fs/aran-cli/releases/download/v<version>`).
- `ARAN_CACHE_DIR`: Custom local directory for cached binaries.
- `ARAN_CLIENT_BINARY`: Point directly to a local `aran-client` binary (skips download).
- `ARAN_SKIP_CHECKSUM=1`: Skip `SHA256SUMS.txt` verification (not recommended).
