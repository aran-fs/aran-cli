# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in `aran-cli` (desktop client, local WebDAV/SMB/NFS server, WinFsp integration, or `npm` launcher), please **do not** open a public GitHub issue with exploit details.

Instead, use GitHub **Private Vulnerability Reporting** (**Security → Advisories → Report a vulnerability**) on `aran-fs/aran-cli` with reproduction steps and affected versions.

## Operational Security Defaults

- **Loopback binding**: `ui`, `tray`, and `serve` refuse non-loopback `--listen` addresses unless `--auth user:pass` is configured.
- **Profile permissions**: Local MetaServer session profiles (`profile.json`) and generated ML-KEM private key files (`keygen --out-priv`) are written with `0600` permissions.
- **Secret inputs**: Prefer `ARAN_PASSWORD` / `ARAN_KEM_PRIVATE_KEY` or `--password-file` / `--kem-private-key-file` instead of shell-visible CLI flags. `aran://` links never accept reusable ML-KEM private seeds in `?pass=`.
- **Installer verification**: `aran-cli-slim` verifies `SHA256SUMS.txt` fail-closed; Windows `winfsp install` verifies the MSI Authenticode signature (and optional `ARAN_WINFSP_SHA256`) before invoking UAC elevation.
