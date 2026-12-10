#!/usr/bin/env python3
"""Validate built aran-cli wheels (PEP 427 + RECORD + uvx / venv smoke test)."""

from __future__ import annotations

import argparse
import base64
import csv
import hashlib
import io
import os
import shutil
import subprocess
import sys
import tempfile
import venv
import zipfile
from pathlib import Path

from build_wheels import DEFAULT_OUT_DIR, DIST_NAME, TARGETS, current_target_key


def sha256_record(data: bytes) -> str:
    digest = hashlib.sha256(data).digest()
    return "sha256=" + base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def inspect_wheel(wheel_path: Path, expected_version: str | None) -> None:
    parts = wheel_path.stem.split("-")
    if len(parts) != 5:
        raise AssertionError(f"Invalid wheel filename format: {wheel_path.name}")
    dist, version, py_tag, abi_tag, plat_tag = parts
    assert dist == DIST_NAME, f"Unexpected distribution name: {dist}"
    assert py_tag == "py3" and abi_tag == "none", f"Unexpected tags: {py_tag}-{abi_tag}"
    if expected_version:
        assert version == expected_version, f"Version mismatch: {version} != {expected_version}"

    dist_info = f"{DIST_NAME}-{version}.dist-info"
    with zipfile.ZipFile(wheel_path, "r") as zf:
        names = set(zf.namelist())
        for required in (
            f"{DIST_NAME}/__init__.py",
            f"{DIST_NAME}/_cli.py",
            f"{DIST_NAME}/__main__.py",
            f"{DIST_NAME}/_version.py",
            f"{dist_info}/METADATA",
            f"{dist_info}/WHEEL",
            f"{dist_info}/entry_points.txt",
            f"{dist_info}/LICENSE",
            f"{dist_info}/RECORD",
        ):
            assert required in names, f"{wheel_path.name} missing {required}"

        bins = [n for n in names if n.startswith(f"{DIST_NAME}/_bin/")]
        assert len(bins) == 1, f"{wheel_path.name} must contain exactly 1 binary, got {bins}"
        bin_arc = bins[0]
        if not bin_arc.endswith(".exe"):
            mode = (zf.getinfo(bin_arc).external_attr >> 16) & 0o777
            assert (mode & 0o111) != 0, f"{wheel_path.name}: {bin_arc} lacks executable bits ({oct(mode)})"

        wheel_meta = zf.read(f"{dist_info}/WHEEL").decode("utf-8")
        assert "Root-Is-Purelib: false" in wheel_meta, f"{wheel_path.name}: Root-Is-Purelib must be false"
        for sub_tag in plat_tag.split("."):
            expected_line = f"Tag: py3-none-{sub_tag}"
            assert expected_line in wheel_meta.splitlines(), (
                f"{wheel_path.name}: WHEEL missing {expected_line!r}"
            )

        record_text = zf.read(f"{dist_info}/RECORD").decode("utf-8")
        recorded: set[str] = set()
        for row in csv.reader(io.StringIO(record_text)):
            if not row:
                continue
            arcname, digest, size_str = row[0], row[1], row[2]
            recorded.add(arcname)
            if arcname == f"{dist_info}/RECORD":
                assert digest == "" and size_str == "", f"RECORD self-entry must have empty hash/size"
                continue
            raw = zf.read(arcname)
            assert digest == sha256_record(raw), f"RECORD digest mismatch for {arcname}"
            assert int(size_str) == len(raw), f"RECORD size mismatch for {arcname}"

        assert recorded == names, f"RECORD entries do not match zip contents in {wheel_path.name}"

    print(f"[verify] OK structure & RECORD: {wheel_path.name}")


def find_host_wheel(wheels: list[Path]) -> Path:
    host_key = current_target_key()
    target = next((t for t in TARGETS if t.key == host_key), None)
    if target is None:
        raise RuntimeError(f"Unsupported host platform: {host_key}")
    suffix = f"-py3-none-{target.wheel_platform_tag}.whl"
    matches = [w for w in wheels if w.name.endswith(suffix)]
    if not matches:
        raise FileNotFoundError(
            f"No wheel found matching host platform {host_key} (suffix {suffix})"
        )
    return matches[0]


def run_cmd(cmd: list[str], env: dict[str, str] | None = None) -> str:
    print(f"[verify] $ {' '.join(cmd)}")
    proc = subprocess.run(
        cmd,
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    out = (proc.stdout or proc.stderr).strip()
    print(f"[verify] -> {out}")
    return out


def verify_with_uvx(wheel_path: Path, expected_version: str | None) -> None:
    uvx = shutil.which("uvx")
    if not uvx:
        print("[verify] uvx not found on PATH; skipping uvx test.")
        return

    with tempfile.TemporaryDirectory(prefix="aran-cli-uv-cache-") as cache_dir:
        env = os.environ.copy()
        env["UV_CACHE_DIR"] = cache_dir

        for bin_name in ("aran-cli", "aran-client"):
            out = run_cmd(
                [uvx, "--no-index", "--from", str(wheel_path), bin_name, "--version"],
                env=env,
            )
            if expected_version and expected_version not in out:
                raise AssertionError(
                    f"Expected version {expected_version!r} in `{bin_name} --version`, got {out!r}"
                )


def verify_with_venv(wheel_path: Path, expected_version: str | None) -> None:
    with tempfile.TemporaryDirectory(prefix="aran-cli-venv-") as tmp_dir:
        venv_dir = Path(tmp_dir) / "venv"
        venv.create(venv_dir, with_pip=True)
        scripts_dir = venv_dir / ("Scripts" if os.name == "nt" else "bin")
        py_bin = scripts_dir / ("python.exe" if os.name == "nt" else "python")

        run_cmd([str(py_bin), "-m", "pip", "install", "--no-deps", "--no-index", str(wheel_path)])

        for bin_name in ("aran-cli", "aran-client"):
            exe = scripts_dir / (f"{bin_name}.exe" if os.name == "nt" else bin_name)
            out = run_cmd([str(exe), "--version"])
            if expected_version and expected_version not in out:
                raise AssertionError(
                    f"Expected version {expected_version!r} from {exe}, got {out!r}"
                )

        out = run_cmd([str(py_bin), "-m", "aran_cli", "--version"])
        if expected_version and expected_version not in out:
            raise AssertionError(f"Expected version {expected_version!r} from python -m aran_cli, got {out!r}")

        api_out = run_cmd(
            [
                str(py_bin),
                "-c",
                "import aran_cli; print(aran_cli.__version__, aran_cli.get_binary_path())",
            ]
        )
        if expected_version and not api_out.startswith(expected_version + " "):
            raise AssertionError(f"Unexpected Python API output: {api_out!r}")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Verify built aran-cli wheels.")
    parser.add_argument(
        "--dist-dir",
        default=str(DEFAULT_OUT_DIR),
        help="Directory containing .whl files (default: python/dist)",
    )
    parser.add_argument(
        "--version",
        default="",
        help="Expected release version (optional)",
    )
    parser.add_argument(
        "--require-uvx",
        action="store_true",
        help="Fail if uvx is not installed on PATH",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    dist_dir = Path(args.dist_dir).resolve()
    wheels = sorted(dist_dir.glob("*.whl"))
    if not wheels:
        raise FileNotFoundError(f"No .whl files found in {dist_dir}")

    expected_version = args.version.strip().lstrip("v") or None
    for wheel in wheels:
        inspect_wheel(wheel, expected_version)

    host_wheel = find_host_wheel(wheels)
    if args.require_uvx and not shutil.which("uvx"):
        raise RuntimeError("uvx is required (--require-uvx) but not found on PATH")

    verify_with_uvx(host_wheel, expected_version)
    verify_with_venv(host_wheel, expected_version)
    print(f"[verify] All checks passed ({len(wheels)} wheel(s) inspected, host wheel executed).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
