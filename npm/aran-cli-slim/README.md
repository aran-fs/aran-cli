# aran-cli-slim

> Website: **https://aran.ivjn.us** · GitHub: **https://github.com/aran-fs/aran-cli**

Lightweight (~4.5 KB) `npx` launcher for **Aran MetaServer** (`aran-client`). Downloads only your current platform's binary on first run from GitHub Releases with fail-closed SHA-256 verification and caches it locally for instant subsequent launches.

> Need an offline all-in-one package that works purely through npm / npmmirror without GitHub access? Use [`aran-cli`](https://www.npmjs.com/package/aran-cli) instead.

## Quick Start (`npx`)

### 1. Download, decrypt & offline tools (no login required)

```bash
npx aran-cli-slim keygen --kem ml-kem-768 --out-pub ./kem.pub --out-priv ./kem.priv
npx aran-cli-slim encrypt ./video.mp4 --method AES-GCM-DET --kem-public-key-file ./kem.pub -o ./video.mp4.Aran
npx aran-cli-slim inspect ./video.mp4.Aran
npx aran-cli-slim verify ./video.mp4.Aran
npx aran-cli-slim pack ./photos -o ./photos-aran --method AES-GCM-DET
npx aran-cli-slim compact ./photos-aran --dry-run
npx aran-cli-slim unpack ./photos-aran/thumb.jpg.Aran -o ./thumb-standalone.jpg.Aran

npx aran-cli-slim decrypt ./video.mp4.Aran --kem-private-key-file ./kem.priv -o ./video-restored.mp4
npx aran-cli-slim fetch ./video.mp4.Aran --cdn https://cdn.ivjn.cn/meta --kem-private-key-file ./kem.priv -o ./video.mp4
npx aran-cli-slim fetch aran://cdn.ivjn.cn/path/to/demo.mp4.Aran -o ./demo.mp4
```

### 2. Login, upload & download files

```bash
npx aran-cli-slim login --server https://meta.ivjn.us --email you@example.com
npx aran-cli-slim ls /
npx aran-cli-slim upload ./demo.mp4 /videos/demo.mp4 --method AES-GCM-DET
npx aran-cli-slim upload --pack ./photos /photos --strategy hybrid
npx aran-cli-slim compact /photos --dry-run
npx aran-cli-slim download /videos/demo.mp4 ./demo.mp4
npx aran-cli-slim warm /videos/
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
- `ARAN_KEY` / `ARAN_PASSWORD` / `ARAN_KEM_PUBLIC_KEY` / `ARAN_KEM_PRIVATE_KEY`: Supply secrets out-of-band without exposing them on the command line.
