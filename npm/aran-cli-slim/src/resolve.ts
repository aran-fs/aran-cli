import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

export interface PlatformBinaryTarget {
  readonly fileName: string;
  readonly os: NodeJS.Platform;
  readonly cpu: string;
}

export const PLATFORM_BINARIES: Record<string, PlatformBinaryTarget> = {
  "win32-x64": {
    fileName: "aran-client-windows-amd64.exe",
    os: "win32",
    cpu: "x64",
  },
  "win32-arm64": {
    fileName: "aran-client-windows-arm64.exe",
    os: "win32",
    cpu: "arm64",
  },
  "darwin-x64": {
    fileName: "aran-client-darwin-amd64",
    os: "darwin",
    cpu: "x64",
  },
  "darwin-arm64": {
    fileName: "aran-client-darwin-arm64",
    os: "darwin",
    cpu: "arm64",
  },
  "linux-x64": {
    fileName: "aran-client-linux-amd64",
    os: "linux",
    cpu: "x64",
  },
  "linux-arm64": {
    fileName: "aran-client-linux-arm64",
    os: "linux",
    cpu: "arm64",
  },
};

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const pkgJsonPath = path.resolve(__dirname, "..", "package.json");

export function getPackageVersion(): string {
  const pkg = JSON.parse(fs.readFileSync(pkgJsonPath, "utf8")) as { version?: string };
  return pkg.version ?? "0.0.0";
}

export function resolvePlatformTarget(
  platform: NodeJS.Platform = process.platform,
  arch: string = process.arch,
): PlatformBinaryTarget | undefined {
  return PLATFORM_BINARIES[`${platform}-${arch}`];
}

export function getCacheDir(version: string = getPackageVersion()): string {
  const override = process.env.ARAN_CACHE_DIR?.trim();
  if (override) {
    return path.join(override, `v${version}`);
  }
  const home = os.homedir();
  if (process.platform === "win32") {
    const localAppData = process.env.LOCALAPPDATA?.trim() || path.join(home, "AppData", "Local");
    return path.join(localAppData, "aran-cli", "bin-cache", `v${version}`);
  }
  if (process.platform === "darwin") {
    return path.join(home, "Library", "Caches", "aran-cli", `v${version}`);
  }
  const xdg = process.env.XDG_CACHE_HOME?.trim() || path.join(home, ".cache");
  return path.join(xdg, "aran-cli", `v${version}`);
}

export function getDownloadBaseUrl(version: string = getPackageVersion()): string {
  const override = process.env.ARAN_DOWNLOAD_BASE_URL?.trim();
  if (override) {
    return override.replace(/\/+$/, "");
  }
  return `https://github.com/aran-fs/aran-cli/releases/download/v${version}`;
}

function ensureExecutable(binPath: string, platform: NodeJS.Platform): void {
  if (platform === "win32") {
    return;
  }
  try {
    fs.accessSync(binPath, fs.constants.X_OK);
  } catch {
    try {
      fs.chmodSync(binPath, 0o755);
    } catch {
      // Ignore if read-only; spawn will report any real permission issue.
    }
  }
}

async function fetchExpectedSha256(baseUrl: string, fileName: string): Promise<string | undefined> {
  if (process.env.ARAN_SKIP_CHECKSUM === "1") {
    return undefined;
  }
  const url = `${baseUrl}/SHA256SUMS.txt`;
  try {
    const res = await fetch(url, { redirect: "follow" });
    if (!res.ok) {
      return undefined;
    }
    const text = await res.text();
    for (const rawLine of text.split(/\r?\n/)) {
      const line = rawLine.trim();
      if (!line) continue;
      const match = line.match(/^([0-9a-fA-F]{64})\s+\*?(.+)$/);
      if (match && path.basename(match[2].trim()) === fileName) {
        return match[1].toLowerCase();
      }
    }
  } catch {
    // Network/missing checksum file handled below when binary fetch runs.
  }
  return undefined;
}

export interface EnsureBinaryOptions {
  platform?: NodeJS.Platform;
  arch?: string;
  version?: string;
  silent?: boolean;
}

export async function ensureBinary(options: EnsureBinaryOptions = {}): Promise<string> {
  const platform = options.platform ?? process.platform;
  const arch = options.arch ?? process.arch;

  const override = process.env.ARAN_CLIENT_BINARY?.trim();
  if (override) {
    if (!fs.existsSync(override)) {
      throw new Error(`ARAN_CLIENT_BINARY points to a missing file: ${override}`);
    }
    ensureExecutable(override, platform);
    return override;
  }

  const key = `${platform}-${arch}`;
  const target = PLATFORM_BINARIES[key];
  if (!target) {
    const supported = Object.keys(PLATFORM_BINARIES).join(", ");
    throw new Error(
      `Unsupported platform "${key}" for aran-cli-slim. Supported targets: ${supported}. ` +
        `Build from source with Go and set ARAN_CLIENT_BINARY=/path/to/aran-client.`,
    );
  }

  const version = options.version ?? getPackageVersion();
  const cacheDir = getCacheDir(version);
  const destPath = path.join(cacheDir, target.fileName);

  if (fs.existsSync(destPath)) {
    const stat = fs.statSync(destPath);
    if (stat.isFile() && stat.size > 0) {
      ensureExecutable(destPath, platform);
      return destPath;
    }
  }

  fs.mkdirSync(cacheDir, { recursive: true });
  const baseUrl = getDownloadBaseUrl(version);
  const downloadUrl = `${baseUrl}/${target.fileName}`;

  if (!options.silent) {
    process.stderr.write(`[aran-cli-slim] Downloading ${target.fileName} (v${version}) from ${baseUrl}...\n`);
  }

  const skipChecksum = process.env.ARAN_SKIP_CHECKSUM === "1";
  const [expectedHash, res] = await Promise.all([
    skipChecksum ? Promise.resolve(undefined) : fetchExpectedSha256(baseUrl, target.fileName),
    fetch(downloadUrl, { redirect: "follow" }),
  ]);

  if (!res.ok) {
    throw new Error(
      `Failed to download ${downloadUrl} (HTTP ${res.status} ${res.statusText}).\n` +
        `Tip: If GitHub Releases is slow/blocked in your network, set ARAN_DOWNLOAD_BASE_URL to a mirror, ` +
        `or use the offline all-in-one package: npx aran-cli`,
    );
  }

  if (!skipChecksum && !expectedHash) {
    throw new Error(
      `Failed to verify ${target.fileName}: SHA256SUMS.txt missing or has no entry at ${baseUrl}/SHA256SUMS.txt.\n` +
        `Refusing to execute an unverified binary. Set ARAN_SKIP_CHECKSUM=1 only if you explicitly trust this source.`,
    );
  }

  const buf = Buffer.from(await res.arrayBuffer());
  if (buf.length === 0) {
    throw new Error(`Downloaded binary from ${downloadUrl} was empty.`);
  }

  if (expectedHash) {
    const actualHash = crypto.createHash("sha256").update(buf).digest("hex");
    if (actualHash !== expectedHash) {
      throw new Error(
        `SHA-256 checksum mismatch for ${target.fileName}: expected ${expectedHash}, got ${actualHash}`,
      );
    }
  }

  const tmpPath = path.join(cacheDir, `${target.fileName}.tmp-${process.pid}-${Date.now()}`);
  try {
    fs.writeFileSync(tmpPath, buf);
    if (platform !== "win32") {
      fs.chmodSync(tmpPath, 0o755);
    }
    try {
      fs.renameSync(tmpPath, destPath);
    } catch {
      // Another concurrent process may have placed destPath first.
      if (!fs.existsSync(destPath)) {
        throw new Error(`Failed to move downloaded binary to ${destPath}`);
      }
      fs.rmSync(tmpPath, { force: true });
    }
  } catch (err) {
    fs.rmSync(tmpPath, { force: true });
    throw err;
  }

  ensureExecutable(destPath, platform);
  if (!options.silent) {
    process.stderr.write(`[aran-cli-slim] Cached at ${destPath}\n`);
  }
  return destPath;
}
