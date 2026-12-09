# Changelog

All notable changes to `aran-cli` are documented in this file.

## [0.7.0] - 2026-12-09

### Added
- **Offline PQC tools**: New subcommands `keygen` (`ml-kem-768` / `ml-kem-1024`, writes `0600` private key files), `encrypt` (local `AES-GCM-DET` / `AES-GCM` / `AES` / `SM4` / `BLOWFISH` / `NONE` block pool creation), `inspect` (local, HTTP/S, or `aran://` manifest summary), and `verify` (SHA-1 block pool integrity check).
- **`aran://` & `web+aran://` scheme support**: `fetch` and `inspect` resolve `aran://`, `web+aran://`, percent-encoded, and doubled-scheme links automatically while strictly rejecting ML-KEM decapsulation keys supplied via URL `?pass=`.
- **Secret file & environment inputs**: Added `--kem-private-key`, `--kem-private-key-file`, `--kem-public-key-file`, `--password-file`, and `ARAN_KEY` / `ARAN_PASSWORD` / `ARAN_KEM_PUBLIC_KEY` / `ARAN_KEM_PRIVATE_KEY` across `fetch`, `upload`, `download`, and `encrypt`.
- **Vault ML-KEM defaults**: `VaultInfo` now supports `default_kem_public_key`, `default_kem`, and `default_kem_private_key`, with automatic key redaction (`DefaultKEMPrivateKey` stripped) in `/_api/status`.
- **Per-upload cipher selection in Web UI**: Added `#upMethod` selector (`仓库默认` / `AES-GCM-DET` / `AES-GCM` / `AES` / `SM4` / `NONE`) backed by validated `?method=` / `X-Aran-Kem-Public-Key` / `X-Aran-Password` handling in `apiFilePut`.

### Fixed & Hardened
- **Bounded manifest cache**: Capped `LocalServer.manifestCache` at 512 entries with FIFO eviction and cleared it on `InvalidateTreeCache()`.
- **WinFsp installer verification (Windows)**: Enforced PowerShell `Get-AuthenticodeSignature` signer validation (`Navimatics` / `Bill Zissimopoulos` / `WinFsp`) and optional `ARAN_WINFSP_SHA256` exact match before elevated `msiexec.exe` execution.

## [0.6.3] - 2026-12-08

- Standalone `fetch`, `ls`, `upload`, and `download` CLI commands with `AES-GCM`, `AES-GCM-DET`, and `ML-KEM` support.
- Embedded WinFsp driver installer and multi-protocol local server (`WebDAV`, `SMB2/3`, `NFSv3`, `P2P`).
