#!/usr/bin/env python3
"""Generate Homebrew Formula/aran-cli.rb from a release version and SHA256SUMS.txt."""

from __future__ import annotations

import argparse
import re
from pathlib import Path

REQUIRED_BINARIES = (
    "aran-client-darwin-arm64",
    "aran-client-darwin-amd64",
    "aran-client-linux-arm64",
    "aran-client-linux-amd64",
)


def parse_checksums(path: Path) -> dict[str, str]:
    sums: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) >= 2:
            digest = parts[0].lower()
            name = parts[-1].lstrip("*")
            if re.fullmatch(r"[0-9a-f]{64}", digest):
                sums[name] = digest
    return sums


SEMVER_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z]+)*$")
REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")


def render_formula(version: str, sums: dict[str, str], repo: str = "aran-fs/aran-cli") -> str:
    ver = version.strip().lstrip("v")
    if not SEMVER_RE.fullmatch(ver):
        raise ValueError(f"Invalid release version: {version!r}")
    repo_clean = repo.strip()
    if not REPO_RE.fullmatch(repo_clean):
        raise ValueError(f"Invalid GitHub repository slug: {repo!r}")

    missing = [name for name in REQUIRED_BINARIES if name not in sums]
    if missing:
        raise RuntimeError(f"Missing required SHA-256 entries: {', '.join(missing)}")

    base_url = f"https://github.com/{repo_clean}/releases/download/v{ver}"
    return f'''class AranCli < Formula
  desc "Local cache client for Aran MetaServer (WebDAV, SMB2, NFSv3, P2P, tray)"
  homepage "https://aran.ivjn.us"
  version "{ver}"
  license "MIT"

  on_macos do
    on_arm do
      url "{base_url}/aran-client-darwin-arm64", using: :nounzip
      sha256 "{sums["aran-client-darwin-arm64"]}"
    end

    on_intel do
      url "{base_url}/aran-client-darwin-amd64", using: :nounzip
      sha256 "{sums["aran-client-darwin-amd64"]}"
    end
  end

  on_linux do
    on_arm do
      url "{base_url}/aran-client-linux-arm64", using: :nounzip
      sha256 "{sums["aran-client-linux-arm64"]}"
    end

    on_intel do
      url "{base_url}/aran-client-linux-amd64", using: :nounzip
      sha256 "{sums["aran-client-linux-amd64"]}"
    end
  end

  def install
    bin_file = Dir["aran-client-*"].first
    bin.install bin_file => "aran-cli"
    bin.install_symlink "aran-cli" => "aran-client"
  end

  test do
    assert_match version.to_s, shell_output("#{{bin}}/aran-cli --version")
    assert_match version.to_s, shell_output("#{{bin}}/aran-client --version")
  end
end
'''


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Generate Homebrew Formula/aran-cli.rb.")
    parser.add_argument("--version", required=True, help="Release version (e.g. 0.6.3 or v0.6.3)")
    parser.add_argument("--checksums", required=True, help="Path to SHA256SUMS.txt")
    parser.add_argument("--out", required=True, help="Output path for Formula/aran-cli.rb")
    parser.add_argument("--repo", default="aran-fs/aran-cli", help="GitHub owner/repo")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    sums = parse_checksums(Path(args.checksums).resolve())
    content = render_formula(args.version, sums, repo=args.repo)
    out_path = Path(args.out).resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(content, encoding="utf-8", newline="\n")
    print(f"[homebrew] Generated {out_path} (v{args.version.lstrip('v')})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
