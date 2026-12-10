#!/usr/bin/env python3
"""Build PEP 427 platform-specific Python wheels for aran-cli (zero build dependencies)."""

from __future__ import annotations

import argparse
import base64
import hashlib
import os
import platform
import re
import shutil
import subprocess
import tempfile
import zipfile
from dataclasses import dataclass
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
PYTHON_DIR = REPO_ROOT / "python"
PKG_SRC_DIR = PYTHON_DIR / "aran_cli"
README_PATH = PYTHON_DIR / "README.md"
LICENSE_PATH = REPO_ROOT / "LICENSE"
DEFAULT_OUT_DIR = PYTHON_DIR / "dist"

PACKAGE_NAME = "aran-cli"
DIST_NAME = "aran_cli"
FIXED_ZIP_TIME = (2026, 1, 1, 0, 0, 0)


@dataclass(frozen=True)
class WheelTarget:
    key: str
    goos: str
    goarch: str
    binary_name: str
    platform_tags: tuple[str, ...]
    executable: bool = True

    @property
    def wheel_platform_tag(self) -> str:
        return ".".join(self.platform_tags)


TARGETS: tuple[WheelTarget, ...] = (
    WheelTarget(
        key="windows-amd64",
        goos="windows",
        goarch="amd64",
        binary_name="aran-client-windows-amd64.exe",
        platform_tags=("win_amd64",),
        executable=False,
    ),
    WheelTarget(
        key="windows-arm64",
        goos="windows",
        goarch="arm64",
        binary_name="aran-client-windows-arm64.exe",
        platform_tags=("win_arm64",),
        executable=False,
    ),
    WheelTarget(
        key="darwin-amd64",
        goos="darwin",
        goarch="amd64",
        binary_name="aran-client-darwin-amd64",
        platform_tags=("macosx_10_15_x86_64",),
    ),
    WheelTarget(
        key="darwin-arm64",
        goos="darwin",
        goarch="arm64",
        binary_name="aran-client-darwin-arm64",
        platform_tags=("macosx_11_0_arm64",),
    ),
    WheelTarget(
        key="linux-amd64",
        goos="linux",
        goarch="amd64",
        binary_name="aran-client-linux-amd64",
        platform_tags=(
            "manylinux_2_17_x86_64",
            "manylinux2014_x86_64",
            "musllinux_1_1_x86_64",
        ),
    ),
    WheelTarget(
        key="linux-arm64",
        goos="linux",
        goarch="arm64",
        binary_name="aran-client-linux-arm64",
        platform_tags=(
            "manylinux_2_17_aarch64",
            "manylinux2014_aarch64",
            "musllinux_1_1_aarch64",
        ),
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
    if not re.fullmatch(r"\d+(?:\.\d+)*(?:(?:a|b|rc)\d+|\.post\d+|\.dev\d+)?", ver):
        raise ValueError(f"Invalid PEP 440 version string: {raw!r}")
    return ver


def current_target_key() -> str:
    sys_name = platform.system().strip().lower()
    if sys_name.startswith("win") or sys_name in {"msys", "cygwin"}:
        os_name = "windows"
    elif sys_name == "darwin":
        os_name = "darwin"
    elif sys_name == "linux":
        os_name = "linux"
    else:
        os_name = sys_name

    machine = platform.machine().strip().lower()
    if machine in {"x86_64", "amd64", "x64"}:
        arch = "amd64"
    elif machine in {"aarch64", "arm64", "armv8b", "armv8l"}:
        arch = "arm64"
    else:
        arch = machine

    return f"{os_name}-{arch}"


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


def build_go_binary(target: WheelTarget, version: str, out_path: Path) -> None:
    env = os.environ.copy()
    env["CGO_ENABLED"] = "0"
    env["GOOS"] = target.goos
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
    print(f"[wheel] go build {target.goos}/{target.goarch} -> {out_path.name}")
    subprocess.run(cmd, cwd=REPO_ROOT, env=env, check=True)


def render_metadata(version: str, readme_text: str) -> bytes:
    headers = [
        "Metadata-Version: 2.3",
        f"Name: {PACKAGE_NAME}",
        f"Version: {version}",
        "Summary: Aran MetaServer cross-platform local cache client (WebDAV / WinFsp / SMB2 / NFSv3 / P2P / System Tray)",
        "Home-page: https://aran.ivjn.us",
        "Author: Aran",
        "License: MIT",
        "Project-URL: Homepage, https://aran.ivjn.us",
        "Project-URL: Repository, https://github.com/aran-fs/aran-cli",
        "Project-URL: Issues, https://github.com/aran-fs/aran-cli/issues",
        "Project-URL: Changelog, https://github.com/aran-fs/aran-cli/blob/main/CHANGELOG.md",
        "Keywords: aran,aran-cli,aran-client,metaserver,webdav,winfsp,smb,nfs,p2p,uvx",
        "Classifier: Development Status :: 4 - Beta",
        "Classifier: Environment :: Console",
        "Classifier: Intended Audience :: Developers",
        "Classifier: Intended Audience :: End Users/Desktop",
        "Classifier: License :: OSI Approved :: MIT License",
        "Classifier: Operating System :: MacOS",
        "Classifier: Operating System :: Microsoft :: Windows",
        "Classifier: Operating System :: POSIX :: Linux",
        "Classifier: Programming Language :: Go",
        "Classifier: Programming Language :: Python :: 3",
        "Classifier: Programming Language :: Python :: 3 :: Only",
        "Classifier: Topic :: System :: Filesystems",
        "Classifier: Topic :: Utilities",
        "Requires-Python: >=3.8",
        "Description-Content-Type: text/markdown",
    ]
    return ("\n".join(headers) + "\n\n" + readme_text.lstrip("\ufeff")).encode("utf-8")


def render_wheel_file(target: WheelTarget) -> bytes:
    lines = [
        "Wheel-Version: 1.0",
        "Generator: aran-cli-wheel-builder",
        "Root-Is-Purelib: false",
        *(f"Tag: py3-none-{tag}" for tag in target.platform_tags),
    ]
    return ("\n".join(lines) + "\n").encode("utf-8")


def render_entry_points() -> bytes:
    return (
        "[console_scripts]\n"
        "aran-cli = aran_cli._cli:main\n"
        "aran-client = aran_cli._cli:main\n"
    ).encode("utf-8")


def record_digest(data: bytes) -> str:
    digest = hashlib.sha256(data).digest()
    encoded = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return f"sha256={encoded}"


def add_zip_bytes(
    zf: zipfile.ZipFile,
    records: list[str],
    arcname: str,
    data: bytes,
    *,
    executable: bool = False,
) -> None:
    info = zipfile.ZipInfo(filename=arcname, date_time=FIXED_ZIP_TIME)
    info.compress_type = zipfile.ZIP_DEFLATED
    info.create_system = 3  # Unix permissions respected by installers on POSIX
    mode = 0o100755 if executable else 0o100644
    info.external_attr = mode << 16
    zf.writestr(info, data, compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)
    records.append(f"{arcname},{record_digest(data)},{len(data)}")


def build_wheel(
    target: WheelTarget,
    version: str,
    binary_path: Path,
    out_dir: Path,
) -> Path:
    wheel_name = f"{DIST_NAME}-{version}-py3-none-{target.wheel_platform_tag}.whl"
    wheel_path = out_dir / wheel_name
    dist_info = f"{DIST_NAME}-{version}.dist-info"

    readme_text = README_PATH.read_text(encoding="utf-8")
    license_bytes = LICENSE_PATH.read_bytes()
    binary_bytes = binary_path.read_bytes()

    records: list[str] = []
    with zipfile.ZipFile(wheel_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for py_file in sorted(PKG_SRC_DIR.glob("*.py")):
            if py_file.name == "_version.py":
                continue
            add_zip_bytes(
                zf,
                records,
                f"{DIST_NAME}/{py_file.name}",
                py_file.read_bytes(),
            )

        version_py = f'"""Package version generated at wheel build time."""\n\n__version__ = "{version}"\n'.encode(
            "utf-8"
        )
        add_zip_bytes(zf, records, f"{DIST_NAME}/_version.py", version_py)

        add_zip_bytes(
            zf,
            records,
            f"{DIST_NAME}/_bin/{target.binary_name}",
            binary_bytes,
            executable=target.executable,
        )

        add_zip_bytes(
            zf,
            records,
            f"{dist_info}/METADATA",
            render_metadata(version, readme_text),
        )
        add_zip_bytes(
            zf,
            records,
            f"{dist_info}/WHEEL",
            render_wheel_file(target),
        )
        add_zip_bytes(
            zf,
            records,
            f"{dist_info}/entry_points.txt",
            render_entry_points(),
        )
        add_zip_bytes(
            zf,
            records,
            f"{dist_info}/LICENSE",
            license_bytes,
        )

        record_arcname = f"{dist_info}/RECORD"
        records.append(f"{record_arcname},,")
        record_info = zipfile.ZipInfo(filename=record_arcname, date_time=FIXED_ZIP_TIME)
        record_info.compress_type = zipfile.ZIP_DEFLATED
        record_info.create_system = 3
        record_info.external_attr = 0o100644 << 16
        zf.writestr(
            record_info,
            ("\n".join(records) + "\n").encode("utf-8"),
            compress_type=zipfile.ZIP_DEFLATED,
            compresslevel=9,
        )

    size_mb = wheel_path.stat().st_size / (1024 * 1024)
    print(f"[wheel] Built {wheel_path.name} ({size_mb:.2f} MB)")
    return wheel_path


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Build aran-cli platform wheels for PyPI / uvx.")
    parser.add_argument("--version", default="", help="Release version (e.g. 0.6.3 or v0.6.3)")
    parser.add_argument(
        "--prebuilt-dir",
        default="",
        help="Directory containing prebuilt aran-client-* binaries",
    )
    parser.add_argument(
        "--checksums",
        default="",
        help="Optional SHA256SUMS.txt file to verify prebuilt binaries before packaging",
    )
    parser.add_argument(
        "--out-dir",
        default=str(DEFAULT_OUT_DIR),
        help="Output directory for built .whl files (default: python/dist)",
    )
    parser.add_argument(
        "--only-current",
        action="store_true",
        help="Build only the wheel matching the current host OS and architecture",
    )
    parser.add_argument(
        "--keep-existing",
        action="store_true",
        help="Do not clean --out-dir before writing new wheels",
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
        host_key = current_target_key()
        selected = [t for t in TARGETS if t.key == host_key]
        if not selected:
            raise RuntimeError(f"Current platform {host_key!r} is not in TARGETS")
    else:
        selected = list(TARGETS)

    checksums: dict[str, str] = {}
    if args.checksums:
        checksums_path = Path(args.checksums).resolve()
        if not checksums_path.is_file():
            raise FileNotFoundError(f"Checksums file not found: {checksums_path}")
        checksums = parse_checksums(checksums_path)

    prebuilt_dir = Path(args.prebuilt_dir).resolve() if args.prebuilt_dir else None

    with tempfile.TemporaryDirectory(prefix="aran-cli-go-build-") as tmp_dir:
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

            built.append(build_wheel(target, version, bin_path, out_dir))

    print(f"[wheel] Done: {len(built)} wheel(s) for aran-cli v{version} in {out_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
