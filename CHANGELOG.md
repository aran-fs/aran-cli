# Changelog

All notable changes to `aran-cli` are documented in this file.

## [0.7.1] - 2026-12-10

### Changed & Improved
- **Default 4-thread concurrency across all block transfer & verification pipelines**:
  - `fetch` & `download`: True multi-threaded parallel block downloader (`downloadManifestParallel`, default `4` workers via `--concurrency` / `-j`, deduplicated per unique hash, direct `WriteAt` with live MB/s throughput, backwards-compatible with `--prefetch`).
  - `upload`, `warm`, `cache fill` / best-effort cache, and unconfigured streaming prefetch default to `4` threads.
  - Regional Autonomy multi-replica writes (`StoreAndReplicate`), `HealNow` anti-entropy healing, and collaborative async cloud flush (`collabFlushLoop`) run concurrently with `4` workers.
  - `compact` tail reads, `unpack` block streaming, and offline `verify` SHA-1 checks run concurrently with `4` workers.

## [0.7.0] - 2026-12-10

### Added
- **Best-Effort Cache (`cache policy` / `cache fill` / Web UI)**: Automatically or manually fills local disk cache toward a configurable target percentage (default `80%`, range `10%–95%`) with three strategies: `head` (first-block priority), `usage` (access frequency + recency score), and `random`, with headroom reservation and isolated background fetches.
- **Regional Block Autonomy (`autonomy set|status|gen-id|heal` / Web UI)**: Pure peer-to-peer multi-client block autonomy that keeps encrypted blocks strictly across client peers (never uploading to BlockServer) with configurable 1–5 replicas (2x 双备份 / 3x 三备份), TLS 1.3 mutual authentication (mTLS), LAN UDP multicast discovery + static peers, account or custom/random `region_id` grouping, strict replica mode, and automatic background healing.
- **Autonomy Domain Acceleration & Domain Collaboration (both enabled by default)**:
  - **Domain Acceleration**: LAN clients in the same autonomy domain automatically reuse each other's cached blocks over mTLS before falling back to BlockServer/CDN.
  - **Domain Collaboration**: Blocks entering upload are staged locally (`AutonomyStagingStore`) so peer LAN clients can immediately read and use un-uploaded/in-flight blocks before BlockServer upload completes (with optional `--async-upload` background flush).
- **SMB2/3 Single-Share & mDNS Discovery**: Consolidated embedded SMB2/3 server into a single visible `aran` share (`\` decrypted root + `\raw` overriding any colliding `/raw` directory) with pure-Go `_smb._tcp.local.` mDNS broadcasting for automatic LAN discovery on VLC, OPlayer, macOS, and Windows.
- **Offline PQC tools**: New subcommands `keygen` (`ml-kem-768` / `ml-kem-1024`, writes `0600` private key files), `encrypt` (local `AES-GCM-DET` / `AES-GCM` / `AES` / `SM4` / `BLOWFISH` / `NONE` block pool creation), `inspect` (local, HTTP/S, or `aran://` manifest summary), and `verify` (SHA-1 block pool integrity check).
- **`aran://` & `web+aran://` scheme support**: `fetch` and `inspect` resolve `aran://`, `web+aran://`, percent-encoded, and doubled-scheme links automatically while strictly rejecting ML-KEM decapsulation keys supplied via URL `?pass=`.
- **Secret file & environment inputs**: Added `--kem-private-key`, `--kem-private-key-file`, `--kem-public-key-file`, `--password-file`, and `ARAN_KEY` / `ARAN_PASSWORD` / `ARAN_KEM_PUBLIC_KEY` / `ARAN_KEM_PRIVATE_KEY` across `fetch`, `upload`, `download`, and `encrypt`.
- **Vault ML-KEM defaults**: `VaultInfo` now supports `default_kem_public_key`, `default_kem`, and `default_kem_private_key`, with automatic key redaction (`DefaultKEMPrivateKey` stripped) in `/_api/status`.
- **Per-upload cipher selection in Web UI**: Added `#upMethod` selector (`仓库默认` / `AES-GCM-DET` / `AES-GCM` / `AES` / `SM4` / `NONE`) backed by validated `?method=` / `X-Aran-Kem-Public-Key` / `X-Aran-Password` handling in `apiFilePut`.

### Fixed & Hardened
- **Default CDN & `/meta` auto-inference**: Updated default CDN to `https://cdn.ivjn.cn/meta` (fallback `https://cdn.ivjn.us/meta`) and automatically infer `<origin>/meta` for `http(s)://` `.Aran` URLs in `fetch` and `warm`.
- **SMB2/3 compatibility**: Fixed raw NTLMSSP (`libsmb2`/VLC/OPlayer), Windows anonymous/guest access (`IPC$` unknown pipes returning `os.ErrNotExist`), compound request signing & `fileIdOffset`, `FSCTL_VALIDATE_NEGOTIATE_INFO`, `ChangeNotify`, and `FileAllocationInformation`.
- **Bounded manifest cache**: Capped `LocalServer.manifestCache` at 512 entries with FIFO eviction and cleared it on `InvalidateTreeCache()`.
- **WinFsp installer verification (Windows)**: Enforced PowerShell `Get-AuthenticodeSignature` signer validation (`Navimatics` / `Bill Zissimopoulos` / `WinFsp`) and optional `ARAN_WINFSP_SHA256` exact match before elevated `msiexec.exe` execution.

## [0.6.3] - 2026-12-08

- Standalone `fetch`, `ls`, `upload`, and `download` CLI commands with `AES-GCM`, `AES-GCM-DET`, and `ML-KEM` support.
- Embedded WinFsp driver installer and multi-protocol local server (`WebDAV`, `SMB2/3`, `NFSv3`, `P2P`).
