# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in `aran-cli` (desktop client, local WebDAV/SMB/NFS server, WinFsp integration, or `npm` launcher), please **do not** open a public GitHub issue with exploit details.

Instead, use GitHub **Private Vulnerability Reporting** (**Security → Advisories → Report a vulnerability**) on `aran-fs/aran-cli` with reproduction steps and affected versions.

## Operational Security Defaults

- **Loopback binding & gateway authentication**:
  - `ui`, `tray`, and `serve` refuse non-loopback `--listen` addresses unless `--auth user:pass` (or explicit `--no-auth` on a trusted LAN) is configured, and enforce constant-time Basic Auth, `Host` / `Sec-Fetch-Site: cross-site` validation, and sandbox CSP on WebDAV downloads.
  - Built-in **SMB2/3** refuses anonymous non-loopback listeners by default (`smb_user` + `smb_pass` required) and enables SMB3 encryption on authenticated non-loopback shares.
  - Built-in **NFSv3** refuses unauthenticated non-loopback listeners (including wildcard `:port`) by default unless `ARAN_ALLOW_NONLOOPBACK_NFS=1` is explicitly set on a trusted LAN.
- **Profile permissions & debug confinement**: Local MetaServer session profiles (`profile.json`) and generated ML-KEM private key files (`keygen --out-priv`) are written with `0600` permissions. Debug logging and Sentry error reporting are **disabled by default** with secret/URL redaction; `/_api/debug` restricts `log_file` strictly under `<profileDir>/logs/`.
- **Secret inputs**: Prefer `ARAN_PASSWORD` / `ARAN_KEM_PRIVATE_KEY` or `--password-file` / `--kem-private-key-file` instead of shell-visible CLI flags. `aran://` links never accept reusable ML-KEM private seeds in `?pass=`.
- **Autonomy mesh authentication**: LAN Regional Autonomy uses TLS 1.3 mTLS, 200k-round PBKDF2 key derivation, and full-field HMAC discovery beacons with nonce replay protection.
- **Installer & launcher verification**: `aran-cli-slim` verifies embedded `dist/checksums.json` (and fail-closed `SHA256SUMS.txt`) over HTTPS-only non-loopback downloads and re-verifies cached binaries before execution; Windows `winfsp install` validates official installer URLs, file-locks the downloaded MSI, and verifies the Authenticode signature (plus optional `ARAN_WINFSP_SHA256`) before invoking UAC elevation.
