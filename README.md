<div align="center">

<a href="https://aran.ivjn.us">
  <img src="docs/banner.svg" alt="aran-cli — Cross-Platform .Aran Client, Drive Mount & Local Gateway" width="640" />
</a>

<br />

[![npm aran-cli](https://img.shields.io/npm/v/aran-cli?label=aran-cli)](https://www.npmjs.com/package/aran-cli)
[![npm aran-cli-slim](https://img.shields.io/npm/v/aran-cli-slim?label=aran-cli-slim)](https://www.npmjs.com/package/aran-cli-slim)
[![PyPI aran-cli](https://img.shields.io/pypi/v/aran-cli?label=pypi%20%7C%20uvx)](https://pypi.org/project/aran-cli/)
[![Homebrew Tap](https://img.shields.io/badge/homebrew-aran--fs%2Ftap-FBB040?logo=homebrew&logoColor=white)](https://github.com/aran-fs/homebrew-tap)
[![Ubuntu PPA](https://img.shields.io/badge/Ubuntu%20PPA-aran--fs%2Faran--cli-E95420?logo=ubuntu&logoColor=white)](https://launchpad.net/~aran-fs/+archive/ubuntu/aran-cli)
[![Fedora COPR](https://copr.fedorainfracloud.org/coprs/ivjnus/aran-cli/package/aran-cli/status_image/last_build.png)](https://copr.fedorainfracloud.org/coprs/ivjnus/aran-cli/)
[![CI](https://github.com/aran-fs/aran-cli/actions/workflows/ci.yml/badge.svg)](https://github.com/aran-fs/aran-cli/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

</div>

> Official Website: **https://aran.ivjn.us** · Core Library: **[aran-fs/aran-core](https://github.com/aran-fs/aran-core)** · Cloud Console: **https://meta.ivjn.us**

Cross-platform local caching client for **Aran MetaServer** (`aran-client`), powered by [aran-core](https://github.com/aran-fs/aran-core) and distributed via **Homebrew** (`brew install aran-fs/tap/aran-cli`), **`uvx aran-cli`** (per-platform Python wheels on PyPI), **`npx aran-cli`** (all-in-one offline npm package), and **`npx aran-cli-slim`** (4.5 KB on-demand GitHub Releases launcher) with zero dependencies, zero `postinstall` scripts, and no external `rclone` requirement.

## Highlights

- **Zero-dependency Homebrew, `uvx` (PyPI) & `npx` (npm) distribution**:
  - **Homebrew** (`macOS` & `Linux`): `brew install aran-fs/tap/aran-cli` installs both `aran-cli` and `aran-client` natively from the official [aran-fs/homebrew-tap](https://github.com/aran-fs/homebrew-tap) tap.
  - **`uvx aran-cli`** (~3.3–4.2 MB per platform): Native platform-specific wheels on PyPI (`win_amd64`, `win_arm64`, `macosx_11_0_arm64`, `macosx_10_15_x86_64`, `manylinux`/`musllinux` `x86_64` & `aarch64`) — `uvx` downloads only your platform's binary.
  - **`npx aran-cli`** (~23 MB): Self-contained single npm package bundling all 6 platform binaries (`win32`/`darwin`/`linux` × `x64`/`arm64`) — works purely through npm / npmmirror without GitHub access.
  - **`npx aran-cli-slim`** (~4.5 KB): Lightweight launcher that downloads only your platform's binary on first run from GitHub Releases over HTTPS with **embedded `dist/checksums.json` + fail-closed `SHA256SUMS.txt` verification** and cached binary re-verification (supports HTTPS `ARAN_DOWNLOAD_BASE_URL` mirrors).
- **Native mounting without `rclone`**:
  - **Windows**: Native WinFsp direct mount (`go-winfsp`, no 50 MB WebClient limit, smooth GB-scale video seeking) + guided Authenticode-verified WinFsp installer.
  - **macOS**: Native `mount_webdav` / built-in NFSv3 / built-in SMB2/3 + native Apple Silicon menu bar tray.
  - **Linux**: Built-in NFSv3 / `davfs2` / `gio` / optional `rclone`.
- **Direct CLI file, packing & offline tools (default 4-thread concurrency + retries)**:
  - `fetch` / `decrypt`: Parallel multi-threaded (`-j 4`) decrypt & download of `.Aran` files offline from a local pool (`--pool`, auto-detects sibling `meta/`) or online from `https://cdn.ivjn.cn/meta` (fallback `https://cdn.ivjn.us/meta`), custom HTTP mirrors, BlockServer, or `aran://` links (with exponential-backoff retries and `--kem-private-key` / `--kem-private-key-file` / `--password-file` / env vars).
  - `keygen` / `encrypt` / `inspect` / `verify`: Offline FIPS 203 `ML-KEM-768/1024` key generation (`0600` private key file), local `AES-GCM-DET` encrypted pool creation, manifest inspection, and parallel SHA-1 integrity verification.
  - `pack` / `compact` / `unpack`: Protocol-native `@offset` sub-block packing (`hybrid` / `ffd` / `stream`), folder compaction (`--dry-run` / `--prune-unreferenced`), and standalone file unpacking.
  - `ls` / `upload` / `download` / `mkdir` / `mv` / `rm` / `warm`: List, encrypt + deduplicate upload (with live progress, `--pack`, Vault ML-KEM defaults, and `--method AES-GCM-DET`), cached parallel download, pre-warming, and remote directory management against MetaServer after logging in.
- **Multi-protocol local server, Best-Effort Cache & Regional Autonomy**:
  - Local WebDAV (decrypted `/` & raw `/raw/` + Range 206), built-in SMB2/3 single share (`aran`: `\` + `\raw`, mDNS discovery, SMB3 encryption on authenticated non-loopback shares), built-in NFSv3 (loopback-only by default), P2P UDP swarm acceleration & seeding, Best-Effort Disk Cache, LAN Regional Autonomy / Domain Acceleration & Collaboration, and local Web UI (`/_ui/` with per-upload cipher selector).

---

## Quick Start (`brew`, `uvx`, or `npx`)

```bash
# macOS / Linux via Homebrew
brew install aran-fs/tap/aran-cli
aran-cli --version

# Ubuntu (Official Launchpad PPA — amd64 & arm64 for 22.04 / 24.04 / 26.04)
sudo add-apt-repository ppa:aran-fs/aran-cli
sudo apt update && sudo apt install aran-cli
aran-cli --version

# Fedora / RHEL / Rocky / AlmaLinux (Official Fedora COPR — x86_64 & aarch64)
sudo dnf copr enable ivjnus/aran-cli
sudo dnf install aran-cli
aran-cli --version

# Direct .deb / .rpm from GitHub Releases (see packaging/linux/README.md)
curl -fsSLO https://github.com/aran-fs/aran-cli/releases/download/v0.7.3/aran-cli_0.7.3_amd64.deb
sudo apt install ./aran-cli_0.7.3_amd64.deb

# Run directly with uvx (PyPI platform wheel — no Node.js required)
uvx aran-cli --version

# Or install globally as a uv tool (provides `aran-cli` and `aran-client`)
uv tool install aran-cli
```

You can use `aran-cli`, `uvx aran-cli`, or `npx aran-cli` interchangeably in all examples below.

### 1. Download, decrypt, or manage offline archives (no login required)

```bash
# Generate an offline post-quantum ML-KEM-768 keypair (private seed written 0600)
npx aran-cli keygen --kem ml-kem-768 --out-pub ./kem.pub --out-priv ./kem.priv

# Encrypt a local file offline with AES-GCM-DET + ML-KEM key_wrap into a local pool
npx aran-cli encrypt ./secret.zip --method AES-GCM-DET --kem-public-key-file ./kem.pub -o ./secret.zip.Aran

# Inspect manifest metadata & verify SHA-1 integrity of all blocks in the pool
npx aran-cli inspect ./secret.zip.Aran
npx aran-cli verify ./secret.zip.Aran

# Decrypt offline directly from the local pool (auto-detects sibling ./meta/ or pass --pool)
npx aran-cli decrypt ./secret.zip.Aran --kem-private-key-file ./kem.priv -o ./secret-restored.zip

# Decrypt & download online from HTTPS CDN, BlockServer, or aran:// link
npx aran-cli fetch ./remote.mp4.Aran --cdn https://cdn.ivjn.cn/meta --kem-private-key-file ./kem.priv -o ./remote.mp4
npx aran-cli-slim fetch aran://cdn.ivjn.cn/path/to/demo.mp4.Aran -o ./demo.mp4
```

### 2. Login, list, upload & download files on MetaServer

```bash
# 1) Login and sync cloud configuration + block sources
npx aran-cli login --server https://meta.ivjn.us --email you@example.com

# 2) List & manage remote directories/files
npx aran-cli ls /
npx aran-cli mkdir /videos
npx aran-cli mv /videos/old.mp4 /videos/demo.mp4
npx aran-cli rm /videos/tmp.txt

# 3) Encrypt, deduplicate & upload a local file to your vault (supports --method AES-GCM-DET & --kem-public-key-file)
npx aran-cli upload ./demo.mp4 /videos/demo.mp4 --method AES-GCM-DET

# 4) Download & decrypt a file from your vault (local cache -> P2P -> CDN/BlockServer -> proxy)
npx aran-cli download /videos/demo.mp4 ./demo-downloaded.mp4 --kem-private-key-file ./kem.priv

# 5) Pre-warm a single file or entire directory into local cache (and optionally CDN edge)
npx aran-cli warm /videos/series/
npx aran-cli warm /videos/demo.mp4 --mode both --concurrency 8

# Export/import raw .Aran manifest only:
npx aran-cli download /videos/demo.mp4 ./demo.mp4.Aran --raw
```

> Secret hygiene: Prefer `--password-file`, `--kem-public-key-file`, `--kem-private-key-file`, or environment variables (`ARAN_KEY`, `ARAN_PASSWORD`, `ARAN_KEM_PUBLIC_KEY`, `ARAN_KEM_PRIVATE_KEY`) over passing secrets in command-line arguments.

### 3. System tray, local WebDAV / SMB2 / NFSv3 & drive mount

```bash
# Start resident system tray + local Web UI (http://127.0.0.1:18080/_ui/)
npx aran-cli

# Mount as a local drive on Windows via native WinFsp (no rclone)
npx aran-cli mount --mount X: --driver winfsp
npx aran-cli winfsp install   # guided official WinFsp MSI installer if not present

# Headless server / NAS (non-loopback WebDAV/UI requires --auth user:pass;
# non-loopback SMB requires smb_user/smb_pass and enables SMB3 encryption;
# non-loopback NFSv3 is blocked by default unless ARAN_ALLOW_NONLOOPBACK_NFS=1)
npx aran-cli config set --smb true --nfs true --p2p true
npx aran-cli ui --no-open --listen 0.0.0.0:18080 --auth admin:strongpass
```

---

## Build from Source & Local Verification

```bash
# Build Go binary directly (Go >= 1.26)
go build -o aran-cli ./cmd/aran-cli
./aran-cli --version

# Build TS launchers + all 6 Go binaries into npm/aran-cli/binaries/ + SHA256SUMS
node npm/scripts/build.mjs

# End-to-end offline npm pack + install + npx smoke test (both aran-cli & aran-cli-slim)
node npm/scripts/verify.mjs

# Build & verify current-platform Python wheel for uvx
python python/scripts/build_wheels.py --only-current
python python/scripts/verify_wheels.py --require-uvx
```

## Small-File & Tail Packing (`pack` / `compact` / `unpack`)

Aran protocol supports protocol-native `@offset` sub-block slicing (`HASH,data_size@offset`), letting many small files and non-full `4MB` file tails share packed blocks cleanly inside a single encryption domain (`hybrid`, `ffd`, or `stream` strategy):

```bash
# Offline directory packing -> Inspect sub-block slices -> Compact fragmented pool -> Detach a single file
aran-cli pack ./photos -o ./photos-aran --method AES-GCM-DET --strategy hybrid
aran-cli inspect ./photos-aran/thumb.jpg.Aran
aran-cli compact ./photos-aran --dry-run
aran-cli compact ./photos-aran --prune-unreferenced
aran-cli unpack ./photos-aran/thumb.jpg.Aran -o ./thumb-standalone.jpg.Aran

# Online MetaServer vault batch pack upload & server-side folder compaction (also available via Web UI)
aran-cli upload --pack ./photos /photos --strategy hybrid
aran-cli compact /photos --dry-run
aran-cli compact /photos
```

## Best-Effort Cache & Regional Autonomy

```bash
# Configure or trigger proactive best-effort disk caching (head | usage | random)
aran-cli cache policy --enabled true --target 80 --strategy head --head-blocks 2
aran-cli cache fill --target 80 --strategy head

# Inspect or configure LAN Autonomy Domain acceleration/collaboration & pure regional autonomy
aran-cli autonomy status
aran-cli autonomy set --enabled true --replicas 2 --generate-id
aran-cli autonomy heal
```

## Debug Mode & Opt-in Sentry

Both debug logging and Sentry error capture are **disabled by default** and only activate when explicitly enabled in configuration (or via `--debug` / env vars):

```bash
# One-off debug logging for any command
aran-cli --debug ls /
aran-cli --debug --debug-log-file ./aran-debug.log fetch ./demo.mp4.Aran

# Persistent local debug & opt-in Sentry configuration (default DSN preconfigured for sentry.ivjn.us; capture & logs OFF by default)
aran-cli debug status
aran-cli debug set --enabled true --log-file ./aran-debug.log
aran-cli debug set --sentry true
aran-cli debug test
```

## Official Website

Source code for **https://aran.ivjn.us** lives in [`website/`](website/).

## License

[MIT](LICENSE)
