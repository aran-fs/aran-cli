# Linux Packaging (`.deb` / `.rpm` / Official Upstream Sources)

This directory contains standard packaging definitions and build scripts for **Debian / Ubuntu (`apt`)** and **Fedora / RHEL / Rocky / Alma / openSUSE (`dnf` / `yum`)**:

- `debian/` — Standard `3.0 (quilt)` Debian source packaging (`control`, `rules`, `copyright`, `changelog`, `aran-cli.links`) configured for **offline vendored Go builds** (`CGO_ENABLED=0 GOTOOLCHAIN=local go build -mod=vendor`).
- `rpm/aran-cli.spec` — Standard Fedora / EPEL / COPR / OBS RPM spec file configured for **offline vendored Go builds** and `%check` verification.
- `scripts/build_packages.py` — Builds binary `.deb` (`amd64`, `arm64`) and `.rpm` (`x86_64`, `aarch64`) packages attached to GitHub Releases.
- `scripts/build_source_bundle.py` — Exports a clean Git tree, vendors Go modules (`go mod vendor`), and generates offline-buildable `.orig.tar.gz`, `.dsc` + `.debian.tar.xz`, and `.src.rpm` artifacts ready for official distro builders.
- `scripts/verify_packages.py` — Validates `.deb` / `.rpm` metadata, file paths, symlinks (`aran-client -> aran-cli`), and executes the host-architecture binary (`--version`).

## 1. Direct User Install from GitHub Releases

### Debian / Ubuntu (`apt`)

```bash
# Replace 0.7.1 and amd64 (or arm64) as needed
curl -fsSLO https://github.com/aran-fs/aran-cli/releases/download/v0.7.1/aran-cli_0.7.1_amd64.deb
sudo apt install ./aran-cli_0.7.1_amd64.deb
aran-cli --version
```

### Fedora / RHEL / Rocky / Alma (`dnf` / `yum`)

```bash
# Replace 0.7.1 and x86_64 (or aarch64) as needed
curl -fsSLO https://github.com/aran-fs/aran-cli/releases/download/v0.7.1/aran-cli-0.7.1-1.x86_64.rpm
sudo dnf install ./aran-cli-0.7.1-1.x86_64.rpm
aran-cli --version
```

## 2. Building Offline Source Bundles (PPA / COPR / OBS / Upstream)

> Note: `go.mod` currently targets **Go 1.26**. Ensure the target distro buildroot provides `golang >= 1.26` (e.g., Fedora Rawhide / recent Fedora, Debian unstable/sid, Ubuntu PPA with a Go 1.26 toolchain package, or OBS `devel:languages:go`).

```bash
# Generate vendored source archives + .dsc (Debian) + .src.rpm (RPM) from a tag:
python3 packaging/linux/scripts/build_source_bundle.py --ref v0.7.1 --version 0.7.1
```

Outputs in `packaging/linux/dist-src/`:

- `aran-cli_0.7.1.orig.tar.gz`, `aran-cli_0.7.1-1.dsc`, `aran-cli_0.7.1-1.debian.tar.xz` (when `dpkg-source` is installed)
- `aran-cli-0.7.1.tar.gz`, `aran-cli.spec`, `aran-cli-0.7.1-1.src.rpm` (when `rpmbuild` is installed)

### Submitting to Fedora COPR (`ivjnus/aran-cli`)

Official COPR project: https://copr.fedorainfracloud.org/coprs/ivjnus/aran-cli/ (Fedora 44 / 45 / Rawhide + EPEL 9 / 10, `x86_64` & `aarch64`).

Users install with:

```bash
sudo dnf copr enable ivjnus/aran-cli
sudo dnf install aran-cli
```

Maintainer build submission:

```bash
# Submit the generated SRPM (or paste the GitHub Release .src.rpm URL in Copr Web UI):
copr-cli build ivjnus/aran-cli https://github.com/aran-fs/aran-cli/releases/download/v0.7.1/aran-cli-0.7.1-1.src.rpm
```

### Submitting to Ubuntu PPA (Launchpad — `ppa:aran-fs/aran-cli`)

Official PPA page: https://launchpad.net/~aran-fs/+archive/ubuntu/aran-cli (configured with `amd64` + `arm64` and `ppa:longsleep/golang-backports` for Go 1.26).

Users install with:

```bash
sudo add-apt-repository ppa:aran-fs/aran-cli
sudo apt update && sudo apt install aran-cli
```

Maintainer upload workflow:

```bash
# 1. Generate vendored source archive & Debian packaging targeting Ubuntu series (noble / jammy / resolute):
python3 packaging/linux/scripts/build_source_bundle.py --ref v0.7.1 --version 0.7.1 --distro noble
# 2. Unpack, sign with the Launchpad-registered OpenPGP key & upload:
dpkg-source -x packaging/linux/dist-src/aran-cli_0.7.1-1.dsc /tmp/aran-cli-ppa
(cd /tmp/aran-cli-ppa && dpkg-buildpackage -S -sa -d -nc -k7799A912C8C7A485273768D500E98AE3D338D098)
dput ppa:aran-fs/aran-cli /tmp/aran-cli_0.7.1-1_source.changes
```

### Submitting to openSUSE Build Service (OBS — Multi-Distro Official APT + YUM)

OBS can build **Debian, Ubuntu, Fedora, RHEL/EPEL, and openSUSE** repositories with GPG signing from the single vendored source bundle:

- Upload `aran-cli_0.7.1.orig.tar.gz`, `aran-cli_0.7.1-1.dsc`, `aran-cli_0.7.1-1.debian.tar.xz` (for Debian/Ubuntu targets) and `aran-cli-0.7.1.tar.gz` + `aran-cli.spec` (for Fedora/RHEL/openSUSE targets) into your OBS package directory via `osc`.

## 3. Local Binary Package Build & Smoke Test (Linux)

```bash
# Build current architecture .deb and .rpm directly from source
python3 packaging/linux/scripts/build_packages.py --only-current
python3 packaging/linux/scripts/verify_packages.py
```
