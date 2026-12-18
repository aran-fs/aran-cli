#!/usr/bin/env python3
"""Build standard Debian (.deb) and RPM (.rpm) binary packages for aran-cli on Linux."""

from __future__ import annotations

import argparse
import email.utils
import gzip
import hashlib
import os
import platform
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
LINUX_PKG_DIR = REPO_ROOT / "packaging" / "linux"
DEBIAN_DIR = LINUX_PKG_DIR / "debian"
LICENSE_PATH = REPO_ROOT / "LICENSE"
README_PATH = REPO_ROOT / "README.md"
DEFAULT_OUT_DIR = LINUX_PKG_DIR / "dist"


@dataclass(frozen=True)
class LinuxTarget:
    goarch: str
    deb_arch: str
    rpm_arch: str
    binary_name: str


TARGETS: tuple[LinuxTarget, ...] = (
    LinuxTarget(
        goarch="amd64",
        deb_arch="amd64",
        rpm_arch="x86_64",
        binary_name="aran-client-linux-amd64",
    ),
    LinuxTarget(
        goarch="arm64",
        deb_arch="arm64",
        rpm_arch="aarch64",
        binary_name="aran-client-linux-arm64",
    ),
)


def read_go_version() -> str:
    main_go = (REPO_ROOT / "cmd" / "aran-cli" / "main.go").read_text(encoding="utf-8")
    match = re.search(r'(?:const|var)\s+version\s*=\s*"([^"]+)"', main_go)
    if not match:
        raise RuntimeError('Could not find `var version = "..."` in cmd/aran-cli/main.go')
    return match.group(1)


def normalize_version(raw: str) -> str:
    ver = raw.strip().lstrip("v")
    if not re.fullmatch(r"[0-9A-Za-z.+~-]+", ver):
        raise ValueError(f"Invalid package version: {raw!r}")
    return ver


def current_goarch() -> str:
    machine = platform.machine().strip().lower()
    if machine in {"x86_64", "amd64", "x64"}:
        return "amd64"
    if machine in {"aarch64", "arm64", "armv8b", "armv8l"}:
        return "arm64"
    return machine


def parse_checksums(path: Path) -> dict[str, str]:
    sums: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) >= 2:
            sums[parts[-1].lstrip("*")] = parts[0].lower()
    return sums


def verify_sha256(file_path: Path, expected_hex: str) -> None:
    actual = hashlib.sha256(file_path.read_bytes()).hexdigest().lower()
    if actual != expected_hex.lower():
        raise RuntimeError(
            f"SHA-256 mismatch for {file_path.name}: expected {expected_hex}, got {actual}"
        )


def build_go_binary(target: LinuxTarget, version: str, out_path: Path) -> None:
    env = os.environ.copy()
    env["CGO_ENABLED"] = "0"
    env["GOOS"] = "linux"
    env["GOARCH"] = target.goarch
    cmd = [
        "go",
        "build",
        "-trimpath",
        f"-ldflags=-s -w -X main.version={version}",
        "-o",
        str(out_path),
        "./cmd/aran-cli",
    ]
    print(f"[linux-pkg] go build linux/{target.goarch} -> {out_path.name}")
    subprocess.run(cmd, cwd=REPO_ROOT, env=env, check=True)


def render_debian_changelog(version: str) -> bytes:
    now = email.utils.format_datetime(datetime.now(timezone.utc))
    text = (
        f"aran-cli ({version}-1) unstable; urgency=medium\n\n"
        f"  * Release aran-cli v{version}.\n\n"
        f" -- Aran Maintainers <maintainers@aran.ivjn.us>  {now}\n"
    )
    return text.encode("utf-8")


def build_deb(target: LinuxTarget, version: str, binary_path: Path, out_dir: Path) -> Path:
    dpkg_deb = shutil.which("dpkg-deb")
    if not dpkg_deb:
        raise RuntimeError("dpkg-deb not found on PATH; install dpkg to build .deb packages")

    out_path = out_dir / f"aran-cli_{version}_{target.deb_arch}.deb"
    with tempfile.TemporaryDirectory(prefix=f"aran-deb-{target.deb_arch}-") as tmp:
        root = Path(tmp) / "pkg"
        debian_meta = root / "DEBIAN"
        usr_bin = root / "usr" / "bin"
        doc_dir = root / "usr" / "share" / "doc" / "aran-cli"
        for d in (debian_meta, usr_bin, doc_dir):
            d.mkdir(parents=True, exist_ok=True)
            os.chmod(d, 0o755)

        bin_dst = usr_bin / "aran-cli"
        shutil.copy2(binary_path, bin_dst)
        os.chmod(bin_dst, 0o755)
        os.symlink("aran-cli", usr_bin / "aran-client")

        copyright_dst = doc_dir / "copyright"
        shutil.copy2(DEBIAN_DIR / "copyright", copyright_dst)
        os.chmod(copyright_dst, 0o644)

        readme_dst = doc_dir / "README.md"
        shutil.copy2(README_PATH, readme_dst)
        os.chmod(readme_dst, 0o644)

        changelog_gz = doc_dir / "changelog.Debian.gz"
        with changelog_gz.open("wb") as raw_fh, gzip.GzipFile(
            filename="", mode="wb", fileobj=raw_fh, mtime=0
        ) as gz:
            gz.write(render_debian_changelog(version))
        os.chmod(changelog_gz, 0o644)

        # Compute Installed-Size (in KiB) and DEBIAN/md5sums for all regular files
        total_bytes = 0
        md5_lines: list[str] = []
        for fpath in sorted(root.rglob("*")):
            if fpath.is_symlink() or not fpath.is_file():
                continue
            if debian_meta in fpath.parents:
                continue
            raw = fpath.read_bytes()
            total_bytes += len(raw)
            rel = fpath.relative_to(root).as_posix()
            md5_hex = hashlib.md5(raw).hexdigest()
            md5_lines.append(f"{md5_hex}  {rel}")

        installed_kb = max(1, (total_bytes + 1023) // 1024)
        control_text = (
            "Package: aran-cli\n"
            f"Version: {version}-1\n"
            "Section: utils\n"
            "Priority: optional\n"
            f"Architecture: {target.deb_arch}\n"
            f"Installed-Size: {installed_kb}\n"
            "Maintainer: Aran Maintainers <maintainers@aran.ivjn.us>\n"
            "Homepage: https://aran.ivjn.us\n"
            "Description: Local cache client for Aran MetaServer (WebDAV / SMB2 / NFSv3 / P2P)\n"
            " Cross-platform CLI and local caching gateway for Aran MetaServer\n"
            " (aran-client), powered by aran-core.\n"
        )
        control_path = debian_meta / "control"
        control_path.write_text(control_text, encoding="utf-8", newline="\n")
        os.chmod(control_path, 0o644)

        md5_path = debian_meta / "md5sums"
        md5_path.write_text("\n".join(md5_lines) + "\n", encoding="utf-8", newline="\n")
        os.chmod(md5_path, 0o644)

        subprocess.run(
            [dpkg_deb, "--root-owner-group", "--build", str(root), str(out_path)],
            check=True,
        )

    size_mb = out_path.stat().st_size / (1024 * 1024)
    print(f"[linux-pkg] Built {out_path.name} ({size_mb:.2f} MB)")
    return out_path


def build_rpm(target: LinuxTarget, version: str, binary_path: Path, out_dir: Path) -> Path:
    rpmbuild = shutil.which("rpmbuild")
    if not rpmbuild:
        raise RuntimeError("rpmbuild not found on PATH; install rpm to build .rpm packages")

    rpm_version = version.replace("-", "~")
    out_path = out_dir / f"aran-cli-{rpm_version}-1.{target.rpm_arch}.rpm"

    with tempfile.TemporaryDirectory(prefix=f"aran-rpm-{target.rpm_arch}-") as tmp:
        topdir = Path(tmp) / "rpmbuild"
        for sub in ("BUILD", "BUILDROOT", "RPMS", "SOURCES", "SPECS", "SRPMS"):
            (topdir / sub).mkdir(parents=True, exist_ok=True)

        shutil.copy2(binary_path, topdir / "SOURCES" / "aran-cli")
        shutil.copy2(LICENSE_PATH, topdir / "SOURCES" / "LICENSE")
        shutil.copy2(README_PATH, topdir / "SOURCES" / "README.md")

        rpm_date = datetime.now(timezone.utc).strftime("%a %b %d %Y")
        spec_text = f"""%global debug_package %{{nil}}
%global __os_install_post %{{nil}}
%global _build_id_links none

Name:           aran-cli
Version:        {rpm_version}
Release:        1
Summary:        Local cache client for Aran MetaServer (WebDAV, SMB2, NFSv3, P2P)
License:        MIT
URL:            https://aran.ivjn.us
AutoReqProv:    no

%description
Cross-platform CLI and local caching gateway for Aran MetaServer (aran-client),
powered by aran-core.

%install
install -Dm0755 %{{_sourcedir}}/aran-cli %{{buildroot}}%{{_bindir}}/aran-cli
ln -sf aran-cli %{{buildroot}}%{{_bindir}}/aran-client
install -Dm0644 %{{_sourcedir}}/LICENSE %{{buildroot}}%{{_licensedir}}/%{{name}}/LICENSE
install -Dm0644 %{{_sourcedir}}/README.md %{{buildroot}}%{{_docdir}}/%{{name}}/README.md

%files
%license %{{_licensedir}}/%{{name}}/LICENSE
%doc %{{_docdir}}/%{{name}}/README.md
%{{_bindir}}/aran-cli
%{{_bindir}}/aran-client

%changelog
* {rpm_date} Aran Maintainers <maintainers@aran.ivjn.us> - {rpm_version}-1
- Release aran-cli v{version}
"""
        spec_path = topdir / "SPECS" / "aran-cli.spec"
        spec_path.write_text(spec_text, encoding="utf-8", newline="\n")

        subprocess.run(
            [
                rpmbuild,
                "-bb",
                "--target",
                f"{target.rpm_arch}-linux",
                "--define",
                f"_topdir {topdir}",
                str(spec_path),
            ],
            check=True,
        )

        built_rpms = list((topdir / "RPMS").rglob("*.rpm"))
        if len(built_rpms) != 1:
            raise RuntimeError(f"Expected 1 RPM output, found {built_rpms}")
        shutil.copy2(built_rpms[0], out_path)

    size_mb = out_path.stat().st_size / (1024 * 1024)
    print(f"[linux-pkg] Built {out_path.name} ({size_mb:.2f} MB)")
    return out_path


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Build .deb and .rpm packages for aran-cli.")
    parser.add_argument("--version", default="", help="Release version (e.g. 0.6.3 or v0.6.3)")
    parser.add_argument(
        "--prebuilt-dir",
        default="",
        help="Directory containing prebuilt aran-client-linux-* binaries",
    )
    parser.add_argument(
        "--checksums",
        default="",
        help="Optional SHA256SUMS.txt to verify prebuilt binaries before packaging",
    )
    parser.add_argument(
        "--format",
        choices=("all", "deb", "rpm"),
        default="all",
        help="Package formats to build (default: all)",
    )
    parser.add_argument(
        "--out-dir",
        default=str(DEFAULT_OUT_DIR),
        help="Output directory for built packages (default: packaging/linux/dist)",
    )
    parser.add_argument(
        "--only-current",
        action="store_true",
        help="Build only for the current Linux host architecture",
    )
    parser.add_argument(
        "--keep-existing",
        action="store_true",
        help="Do not clean --out-dir before writing new packages",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    version = normalize_version(args.version or read_go_version())
    out_dir = Path(args.out_dir).resolve()
    if out_dir.exists() and not args.keep_existing:
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    if args.only_current:
        arch = current_goarch()
        selected = [t for t in TARGETS if t.goarch == arch]
        if not selected:
            raise RuntimeError(f"Current architecture {arch!r} is not in TARGETS")
    else:
        selected = list(TARGETS)

    checksums: dict[str, str] = {}
    if args.checksums:
        checksums_path = Path(args.checksums).resolve()
        if not checksums_path.is_file():
            raise FileNotFoundError(f"Checksums file not found: {checksums_path}")
        checksums = parse_checksums(checksums_path)

    prebuilt_dir = Path(args.prebuilt_dir).resolve() if args.prebuilt_dir else None

    with tempfile.TemporaryDirectory(prefix="aran-linux-go-build-") as tmp_dir:
        tmp_path = Path(tmp_dir)
        built: list[Path] = []
        for target in selected:
            if prebuilt_dir is not None:
                bin_path = prebuilt_dir / target.binary_name
                if not bin_path.is_file():
                    raise FileNotFoundError(
                        f"Missing prebuilt binary {target.binary_name} in {prebuilt_dir}"
                    )
                if checksums:
                    expected = checksums.get(target.binary_name)
                    if not expected:
                        raise RuntimeError(
                            f"Missing SHA-256 entry for {target.binary_name} in {args.checksums}"
                        )
                    verify_sha256(bin_path, expected)
            else:
                bin_path = tmp_path / target.binary_name
                build_go_binary(target, version, bin_path)

            if args.format in ("all", "deb"):
                built.append(build_deb(target, version, bin_path, out_dir))
            if args.format in ("all", "rpm"):
                built.append(build_rpm(target, version, bin_path, out_dir))

    print(f"[linux-pkg] Done: {len(built)} package(s) in {out_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
