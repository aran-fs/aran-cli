#!/usr/bin/env python3
"""Build offline-buildable source archives (with Go vendor/) for Debian/PPA, Fedora COPR, and OBS."""

from __future__ import annotations

import argparse
import email.utils
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
from datetime import datetime, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
LINUX_PKG_DIR = REPO_ROOT / "packaging" / "linux"
DEBIAN_SRC_DIR = LINUX_PKG_DIR / "debian"
RPM_SPEC_TEMPLATE = LINUX_PKG_DIR / "rpm" / "aran-cli.spec"
DEFAULT_OUT_DIR = LINUX_PKG_DIR / "dist-src"


def read_go_version(tree: Path) -> str:
    main_go = (tree / "cmd" / "aran-cli" / "main.go").read_text(encoding="utf-8")
    match = re.search(r'(?:const|var)\s+version\s*=\s*"([^"]+)"', main_go)
    if not match:
        raise RuntimeError('Could not find `var version = "..."` in cmd/aran-cli/main.go')
    return match.group(1)


def normalize_version(raw: str) -> str:
    ver = raw.strip().lstrip("v")
    if not re.fullmatch(r"[0-9A-Za-z.+~-]+", ver):
        raise ValueError(f"Invalid version: {raw!r}")
    return ver


def export_git_tree(ref: str, dest: Path) -> None:
    archive_bytes = subprocess.check_output(
        ["git", "archive", "--format=tar", ref],
        cwd=REPO_ROOT,
    )
    dest.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(suffix=".tar", delete=False) as tf:
        tf.write(archive_bytes)
        tar_path = Path(tf.name)
    try:
        with tarfile.open(tar_path, "r") as archive:
            archive.extractall(dest, filter="data")
    finally:
        tar_path.unlink(missing_ok=True)


def run_go_mod_vendor(src_tree: Path) -> None:
    print("[linux-src] Running `go mod vendor` for offline distro builds...")
    subprocess.run(["go", "mod", "vendor"], cwd=src_tree, check=True)


def create_tar_gz(src_dir: Path, top_folder: str, out_path: Path) -> None:
    with tarfile.open(out_path, "w:gz", format=tarfile.GNU_FORMAT) as tar:
        tar.add(src_dir, arcname=top_folder)
    size_mb = out_path.stat().st_size / (1024 * 1024)
    print(f"[linux-src] Created {out_path.name} ({size_mb:.2f} MB)")


def render_debian_changelog(version: str, distro: str) -> str:
    now = email.utils.format_datetime(datetime.now(timezone.utc))
    return (
        f"aran-cli ({version}-1) {distro}; urgency=medium\n\n"
        f"  * Release aran-cli v{version} with vendored Go dependencies.\n\n"
        f" -- Aran Maintainers <maintainers@aran.ivjn.us>  {now}\n"
    )


def render_rpm_spec(version: str) -> str:
    rpm_ver = version.replace("-", "~")
    rpm_date = datetime.now(timezone.utc).strftime("%a %b %d %Y")
    text = RPM_SPEC_TEMPLATE.read_text(encoding="utf-8")
    text = re.sub(r"^Version:\s+.*$", f"Version:        {rpm_ver}", text, flags=re.MULTILINE)
    changelog_entry = (
        f"%changelog\n"
        f"* {rpm_date} Aran Maintainers <maintainers@aran.ivjn.us> - {rpm_ver}-1\n"
        f"- Release aran-cli v{version}\n"
    )
    text = re.sub(r"%changelog[\s\S]*\Z", changelog_entry, text)
    return text


def build_srpm_if_available(tarball_path: Path, spec_path: Path, out_dir: Path) -> Path | None:
    rpmbuild = shutil.which("rpmbuild")
    if not rpmbuild:
        print("[linux-src] rpmbuild not found; skipped .src.rpm generation (tar.gz + .spec ready).")
        return None

    with tempfile.TemporaryDirectory(prefix="aran-srpm-") as tmp:
        topdir = Path(tmp) / "rpmbuild"
        for sub in ("BUILD", "BUILDROOT", "RPMS", "SOURCES", "SPECS", "SRPMS"):
            (topdir / sub).mkdir(parents=True, exist_ok=True)
        shutil.copy2(tarball_path, topdir / "SOURCES" / tarball_path.name)
        shutil.copy2(spec_path, topdir / "SPECS" / spec_path.name)
        subprocess.run(
            [rpmbuild, "-bs", "--define", f"_topdir {topdir}", str(topdir / "SPECS" / spec_path.name)],
            check=True,
        )
        srpms = list((topdir / "SRPMS").glob("*.src.rpm"))
        if len(srpms) != 1:
            raise RuntimeError(f"Expected 1 SRPM, found {srpms}")
        dst = out_dir / srpms[0].name
        shutil.copy2(srpms[0], dst)
        print(f"[linux-src] Built SRPM {dst.name}")
        return dst


def build_debian_source_if_available(
    src_tree: Path,
    orig_tarball: Path,
    version: str,
    distro: str,
    out_dir: Path,
) -> Path | None:
    dpkg_source = shutil.which("dpkg-source")
    if not dpkg_source:
        print("[linux-src] dpkg-source not found; skipped .dsc generation (.orig.tar.gz ready).")
        return None

    with tempfile.TemporaryDirectory(prefix="aran-debsrc-") as tmp:
        work = Path(tmp)
        unpacked = work / f"aran-cli-{version}"
        shutil.copytree(src_tree, unpacked)
        shutil.copy2(orig_tarball, work / orig_tarball.name)

        deb_dst = unpacked / "debian"
        shutil.copytree(DEBIAN_SRC_DIR, deb_dst)
        (deb_dst / "changelog").write_text(
            render_debian_changelog(version, distro),
            encoding="utf-8",
            newline="\n",
        )
        os.chmod(deb_dst / "rules", 0o755)

        subprocess.run([dpkg_source, "-b", unpacked.name], cwd=work, check=True)
        dsc_files = list(work.glob("*.dsc"))
        for ext in ("*.dsc", "*.debian.tar.*"):
            for artifact in work.glob(ext):
                shutil.copy2(artifact, out_dir / artifact.name)
                print(f"[linux-src] Built Debian source artifact {artifact.name}")
        return (out_dir / dsc_files[0].name) if dsc_files else None


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Build offline vendored source bundles for Debian/PPA, Fedora COPR, and OBS."
    )
    parser.add_argument("--ref", default="HEAD", help="Git ref/tag to archive (default: HEAD)")
    parser.add_argument("--version", default="", help="Override release version")
    parser.add_argument(
        "--distro",
        default="unstable",
        help="Debian/Ubuntu distribution target for changelog (e.g. unstable, noble, jammy)",
    )
    parser.add_argument(
        "--out-dir",
        default=str(DEFAULT_OUT_DIR),
        help="Output directory (default: packaging/linux/dist-src)",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    out_dir = Path(args.out_dir).resolve()
    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="aran-src-export-") as tmp:
        src_tree = Path(tmp) / "src"
        export_git_tree(args.ref, src_tree)
        version = normalize_version(args.version or read_go_version(src_tree))
        run_go_mod_vendor(src_tree)

        rpm_ver = version.replace("-", "~")
        rpm_tarball = out_dir / f"aran-cli-{rpm_ver}.tar.gz"
        create_tar_gz(src_tree, f"aran-cli-{rpm_ver}", rpm_tarball)

        deb_orig = out_dir / f"aran-cli_{version}.orig.tar.gz"
        shutil.copy2(rpm_tarball, deb_orig)
        print(f"[linux-src] Created {deb_orig.name}")

        spec_out = out_dir / "aran-cli.spec"
        spec_out.write_text(render_rpm_spec(version), encoding="utf-8", newline="\n")
        print(f"[linux-src] Rendered {spec_out.name}")

        build_srpm_if_available(rpm_tarball, spec_out, out_dir)
        build_debian_source_if_available(src_tree, deb_orig, version, args.distro, out_dir)

    print(f"[linux-src] Done: source artifacts written to {out_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
