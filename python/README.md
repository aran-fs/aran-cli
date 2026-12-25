# aran-cli

> Website: **https://aran.ivjn.us** · GitHub: **https://github.com/aran-fs/aran-cli** · Cloud Console: **https://meta.ivjn.us**

Cross-platform CLI & local cache client for **Aran MetaServer** (`aran-client`), distributed as lightweight **platform-specific Python wheels** for instant execution via **`uvx aran-cli`** — zero runtime dependencies, no compilation, and no external `rclone` requirement.

## Quick Start (`uvx` / `uv`)

```bash
# Run immediately with uvx (downloads only your platform's native binary wheel)
uvx aran-cli --version

# Or install globally as a persistent CLI tool (provides `aran-cli` and `aran-client`)
uv tool install aran-cli
aran-cli --version
```

Also works with `pipx` and `pip`:

```bash
pipx run aran-cli --version
pip install aran-cli
```

### 1. Offline post-quantum archive tools (no login required)

```bash
# Generate an offline FIPS 203 ML-KEM-768 keypair (private seed written 0600)
uvx aran-cli keygen --kem ml-kem-768 --out-pub ./kem.pub --out-priv ./kem.priv

# Encrypt a local file offline with AES-GCM-DET + ML-KEM key_wrap
uvx aran-cli encrypt ./video.mp4 --method AES-GCM-DET --kem-public-key-file ./kem.pub -o ./video.mp4.Aran

# Inspect manifest metadata & verify SHA-1 integrity of all blocks
uvx aran-cli inspect ./video.mp4.Aran
uvx aran-cli verify ./video.mp4.Aran

# Pack small files & tails offline into shared 4MB blocks, compact, or unpack
uvx aran-cli pack ./photos -o ./photos-aran --method AES-GCM-DET --strategy hybrid
uvx aran-cli compact ./photos-aran --dry-run
uvx aran-cli unpack ./photos-aran/thumb.jpg.Aran -o ./thumb-standalone.jpg.Aran

# Decrypt offline directly from local pool (auto-detects ./meta/ or pass --pool)
uvx aran-cli decrypt ./video.mp4.Aran --kem-private-key-file ./kem.priv -o ./video-restored.mp4

# Decrypt online from CDN, HTTPS URL, or aran:// link
uvx aran-cli fetch ./video.mp4.Aran --cdn https://cdn.ivjn.cn/meta -o ./video.mp4
uvx aran-cli fetch aran://cdn.ivjn.cn/path/to/demo.mp4.Aran --kem-private-key-file ./kem.priv -o ./demo.mp4
```

### 2. Login, list, upload & download on MetaServer

```bash
# Login and sync cloud config from MetaServer
uvx aran-cli login --server https://meta.ivjn.us --email you@example.com

# List & manage remote directories/files
uvx aran-cli ls /
uvx aran-cli mkdir /videos
uvx aran-cli mv /videos/old.mp4 /videos/demo.mp4
uvx aran-cli rm /videos/tmp.txt

# Encrypt, deduplicate & upload a local file or packed directory (default 4 threads)
uvx aran-cli upload ./demo.mp4 /videos/demo.mp4 --method AES-GCM-DET
uvx aran-cli upload --pack ./photos /photos --strategy hybrid
uvx aran-cli compact /photos --dry-run

# Download & decrypt a remote file (local cache -> P2P -> CDN/BlockServer -> proxy)
uvx aran-cli download /videos/demo.mp4 ./demo.mp4

# Pre-warm a file or directory into local cache / CDN edge
uvx aran-cli warm /videos/ --mode local
```

### 3. System tray, local WebDAV / SMB2 / NFSv3, cache & autonomy

```bash
# Start system tray + local Web UI (default when no args are given)
uvx aran-cli

# Start local cached WebDAV / SMB2 / NFSv3 + Web UI
uvx aran-cli serve

# Mount as a local drive on Windows via native WinFsp (no rclone)
uvx aran-cli mount --mount X: --driver winfsp
uvx aran-cli winfsp status
uvx aran-cli winfsp install

# Best-Effort Cache, Regional Autonomy & Opt-in Debug / Sentry
uvx aran-cli cache policy --enabled true --target 80 --strategy head --head-blocks 2
uvx aran-cli autonomy status
uvx aran-cli debug status
```

## Supported Platforms

Each PyPI wheel bundles only the native Go binary for its target platform (~4–5 MB compressed):

- **Windows** `x86_64` (`win_amd64`) & `ARM64` (`win_arm64`) — native WinFsp, SMB2/3, NFSv3, WebDAV, P2P, System Tray
- **macOS** Apple Silicon (`macosx_11_0_arm64`, native menu bar tray) & Intel (`macosx_10_15_x86_64`)
- **Linux** `x86_64` & `aarch64` (`manylinux` + `musllinux` static binaries — works on glibc & Alpine/musl)

## Programmatic Usage (Python)

```python
from aran_cli import get_binary_path, run_aran_client

print("Binary:", get_binary_path())
exit_code = run_aran_client(["--version"])
```

## Environment Variables

- `ARAN_CLIENT_BINARY`: Override the resolved binary path with a custom local `aran-client` executable.
- `ARAN_KEY` / `ARAN_PASSWORD` / `ARAN_KEM_PUBLIC_KEY` / `ARAN_KEM_PRIVATE_KEY`: Supply secrets out-of-band without exposing them on the command line.
- `ARAN_TOKEN` / `ARAN_AUTH`: MetaServer API token / local HTTP Basic Auth credentials (`user:pass`).
- `ARAN_DEBUG` / `ARAN_DEBUG_LOG_FILE` / `ARAN_SENTRY_ENABLED` / `ARAN_SENTRY_DSN` / `ARAN_SENTRY_ENV`: Opt-in debug logging and Sentry error reporting (both disabled by default).
- `ARAN_ALLOW_NONLOOPBACK_NFS=1`: Explicitly allow unauthenticated NFSv3 on non-loopback addresses (trusted LAN only).
