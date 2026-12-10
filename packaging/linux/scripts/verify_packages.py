#!/usr/bin/env python3
"""Verify built .deb and .rpm packages (metadata, file list, and binary execution smoke test)."""

from __future__ import annotations

import argparse
import platform
import shutil
import subprocess
import tempfile
from pathlib import Path

from build_packages import DEFAULT_OUT_DIR, current_goarch


def run_capture(cmd: list[str]) -> str:
    print(f"[linux-verify] $ {' '.join(cmd)}")
    proc = subprocess.run(cmd, capture_output=True, text=True, check=True)
    return (proc.stdout or proc.stderr).strip()


def verify_deb(deb_path: Path, expected_version: str | None, host_arch: str) -> None:
    info = run_capture(["dpkg-deb", "--info", str(deb_path)])
    assert "Package: aran-cli" in info, f"{deb_path.name}: missing Package: aran-cli"
    if expected_version:
        assert f"Version: {expected_version}-1" in info, f"{deb_path.name}: version mismatch"

    contents = run_capture(["dpkg-deb", "--contents", str(deb_path)])
    assert "./usr/bin/aran-cli" in contents, f"{deb_path.name}: missing /usr/bin/aran-cli"
    assert "./usr/bin/aran-client -> aran-cli" in contents, f"{deb_path.name}: missing aran-client symlink"
    assert "./usr/share/doc/aran-cli/copyright" in contents, f"{deb_path.name}: missing copyright"

    if deb_path.name.endswith(f"_{host_arch}.deb"):
        with tempfile.TemporaryDirectory(prefix="aran-deb-verify-") as tmp:
            tmp_path = Path(tmp)
            subprocess.run(["dpkg-deb", "-x", str(deb_path), str(tmp_path)], check=True)
            for exe in ("aran-cli", "aran-client"):
                out = run_capture([str(tmp_path / "usr" / "bin" / exe), "--version"])
                print(f"[linux-verify] -> {out}")
                if expected_version and expected_version not in out:
                    raise AssertionError(f"{exe} --version mismatch: {out!r}")

    print(f"[linux-verify] OK .deb: {deb_path.name}")


def verify_rpm(rpm_path: Path, expected_version: str | None, host_rpm_arch: str) -> None:
    rpm = shutil.which("rpm")
    if not rpm:
        raise RuntimeError("rpm command not found on PATH")

    info = run_capture([rpm, "-qip", str(rpm_path)])
    assert "aran-cli" in info, f"{rpm_path.name}: missing aran-cli metadata"
    if expected_version:
        rpm_ver = expected_version.replace("-", "~")
        assert rpm_ver in info, f"{rpm_path.name}: version {rpm_ver} not found in rpm -qip"

    files = run_capture([rpm, "-qlp", str(rpm_path)]).splitlines()
    assert "/usr/bin/aran-cli" in files, f"{rpm_path.name}: missing /usr/bin/aran-cli"
    assert "/usr/bin/aran-client" in files, f"{rpm_path.name}: missing /usr/bin/aran-client"

    if rpm_path.name.endswith(f".{host_rpm_arch}.rpm") and shutil.which("rpm2cpio") and shutil.which("cpio"):
        with tempfile.TemporaryDirectory(prefix="aran-rpm-verify-") as tmp:
            tmp_path = Path(tmp)
            p1 = subprocess.Popen(["rpm2cpio", str(rpm_path)], stdout=subprocess.PIPE)
            p2 = subprocess.Popen(
                ["cpio", "-idmv"],
                cwd=tmp_path,
                stdin=p1.stdout,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            assert p1.stdout is not None
            p1.stdout.close()
            _, err = p2.communicate()
            if p2.returncode != 0:
                raise RuntimeError(f"cpio extraction failed: {err.decode('utf-8', 'replace')}")
            for exe in ("aran-cli", "aran-client"):
                out = run_capture([str(tmp_path / "usr" / "bin" / exe), "--version"])
                print(f"[linux-verify] -> {out}")
                if expected_version and expected_version not in out:
                    raise AssertionError(f"{exe} --version mismatch: {out!r}")

    print(f"[linux-verify] OK .rpm: {rpm_path.name}")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Verify built .deb and .rpm packages.")
    parser.add_argument(
        "--dist-dir",
        default=str(DEFAULT_OUT_DIR),
        help="Directory containing .deb and/or .rpm packages",
    )
    parser.add_argument("--version", default="", help="Expected release version")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    dist_dir = Path(args.dist_dir).resolve()
    debs = sorted(dist_dir.glob("*.deb"))
    rpms = sorted(p for p in dist_dir.glob("*.rpm") if not p.name.endswith(".src.rpm"))
    if not debs and not rpms:
        raise FileNotFoundError(f"No .deb or .rpm packages found in {dist_dir}")

    expected_version = args.version.strip().lstrip("v") or None
    host_arch = current_goarch()
    host_rpm_arch = "x86_64" if host_arch == "amd64" else ("aarch64" if host_arch == "arm64" else platform.machine())

    for deb in debs:
        verify_deb(deb, expected_version, host_arch)
    for rpm in rpms:
        verify_rpm(rpm, expected_version, host_rpm_arch)

    print(f"[linux-verify] All checks passed ({len(debs)} .deb, {len(rpms)} .rpm).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
