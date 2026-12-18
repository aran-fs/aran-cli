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
const embeddedChecksumsPath = path.resolve(__dirname, "checksums.json");

const SAFE_VERSION_RE = /^[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z]+)*$/;
const SHA256_RE = /^[0-9a-f]{64}$/;
const MAX_REDIRECTS = 5;
const MAX_CHECKSUMS_BYTES = 256 * 1024;
const MAX_BINARY_BYTES = 128 * 1024 * 1024;
const FETCH_TIMEOUT_MS = 60_000;

function validateVersion(version: string): string {
  const clean = version.trim().replace(/^v/, "");
  if (!SAFE_VERSION_RE.test(clean)) {
    throw new Error(`Invalid aran-cli version string: ${JSON.stringify(version)}`);
  }
  return clean;
}

function isLoopbackHost(hostname: string): boolean {
  const h = hostname.toLowerCase();
  return h === "127.0.0.1" || h === "localhost" || h === "::1" || h === "[::1]";
}

function validateDownloadUrl(rawUrl: string, requireHttps: boolean): URL {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error(`Invalid download URL: ${rawUrl}`);
  }
  if (parsed.username || parsed.password) {
    throw new Error(`Download URL must not embed credentials: ${parsed.origin}${parsed.pathname}`);
  }
  if (parsed.protocol === "https:") {
    return parsed;
  }
  if (!requireHttps && parsed.protocol === "http:" && isLoopbackHost(parsed.hostname)) {
    return parsed;
  }
  throw new Error(
    `Refusing insecure download URL (${parsed.protocol}//${parsed.host}): HTTPS is required for non-loopback downloads.`,
  );
}

async function fetchBoundedBytes(
  rawUrl: string,
  maxBytes: number,
  timeoutMs: number = FETCH_TIMEOUT_MS,
): Promise<{ status: number; statusText: string; ok: boolean; body: Buffer }> {
  let currentUrl = validateDownloadUrl(rawUrl, false);
  let mustStayHttps = currentUrl.protocol === "https:";

  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    const res = await fetch(currentUrl.toString(), {
      redirect: "manual",
      signal: AbortSignal.timeout(timeoutMs),
    });

    if (res.status >= 300 && res.status < 400) {
      await res.body?.cancel().catch(() => {});
      const location = res.headers.get("location");
      if (!location) {
        return { status: res.status, statusText: res.statusText, ok: false, body: Buffer.alloc(0) };
      }
      if (hop === MAX_REDIRECTS) {
        throw new Error(`Too many redirects (>${MAX_REDIRECTS}) while downloading ${rawUrl}`);
      }
      const nextUrl = new URL(location, currentUrl);
      currentUrl = validateDownloadUrl(nextUrl.toString(), mustStayHttps);
      if (currentUrl.protocol === "https:") {
        mustStayHttps = true;
      }
      continue;
    }

    if (!res.ok) {
      await res.body?.cancel().catch(() => {});
      return { status: res.status, statusText: res.statusText, ok: false, body: Buffer.alloc(0) };
    }

    const clHeader = res.headers.get("content-length");
    if (clHeader) {
      const declared = Number(clHeader);
      if (Number.isFinite(declared) && declared > maxBytes) {
        throw new Error(`Download from ${currentUrl.origin}${currentUrl.pathname} exceeds ${maxBytes} byte limit`);
      }
    }

    const chunks: Buffer[] = [];
    let total = 0;
    if (res.body) {
      const reader = res.body.getReader();
      try {
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          if (!value) continue;
          total += value.byteLength;
          if (total > maxBytes) {
            await reader.cancel();
            throw new Error(
              `Download from ${currentUrl.origin}${currentUrl.pathname} exceeded ${maxBytes} byte limit`,
            );
          }
          chunks.push(Buffer.from(value));
        }
      } finally {
        reader.releaseLock();
      }
    } else {
      const buf = Buffer.from(await res.arrayBuffer());
      if (buf.length > maxBytes) {
        throw new Error(`Download from ${currentUrl.origin}${currentUrl.pathname} exceeded ${maxBytes} byte limit`);
      }
      chunks.push(buf);
    }

    return { status: res.status, statusText: res.statusText, ok: true, body: Buffer.concat(chunks) };
  }

  throw new Error(`Too many redirects while downloading ${rawUrl}`);
}

function getEmbeddedExpectedSha256(version: string, fileName: string): string | undefined {
  try {
    if (!fs.existsSync(embeddedChecksumsPath)) {
      return undefined;
    }
    const parsed = JSON.parse(fs.readFileSync(embeddedChecksumsPath, "utf8")) as {
      version?: string;
      sha256?: Record<string, string>;
    };
    if (parsed.version !== version || !parsed.sha256) {
      return undefined;
    }
    const digest = parsed.sha256[fileName]?.toLowerCase();
    return digest && SHA256_RE.test(digest) ? digest : undefined;
  } catch {
    return undefined;
  }
}

function fileSha256(filePath: string): string {
  return crypto.createHash("sha256").update(fs.readFileSync(filePath)).digest("hex");
}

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
  const cleanVer = validateVersion(version);
  const override = process.env.ARAN_CACHE_DIR?.trim();
  if (override) {
    return path.join(override, `v${cleanVer}`);
  }
  const home = os.homedir();
  if (process.platform === "win32") {
    const localAppData = process.env.LOCALAPPDATA?.trim() || path.join(home, "AppData", "Local");
    return path.join(localAppData, "aran-cli", "bin-cache", `v${cleanVer}`);
  }
  if (process.platform === "darwin") {
    return path.join(home, "Library", "Caches", "aran-cli", `v${cleanVer}`);
  }
  const xdg = process.env.XDG_CACHE_HOME?.trim() || path.join(home, ".cache");
  return path.join(xdg, "aran-cli", `v${cleanVer}`);
}

export function getDownloadBaseUrl(version: string = getPackageVersion()): string {
  const cleanVer = validateVersion(version);
  const override = process.env.ARAN_DOWNLOAD_BASE_URL?.trim();
  if (override) {
    const trimmed = override.replace(/\/+$/, "");
    validateDownloadUrl(trimmed, false);
    return trimmed;
  }
  return `https://github.com/aran-fs/aran-cli/releases/download/v${cleanVer}`;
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
      // Ignore if read-only; spawn will surface any real permission issue.
    }
  }
}

async function fetchExpectedSha256(baseUrl: string, fileName: string): Promise<string | undefined> {
  if (process.env.ARAN_SKIP_CHECKSUM === "1") {
    return undefined;
  }
  const url = `${baseUrl}/SHA256SUMS.txt`;
  try {
    const res = await fetchBoundedBytes(url, MAX_CHECKSUMS_BYTES, 30_000);
    if (!res.ok) {
      return undefined;
    }
    const text = res.body.toString("utf8");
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
    let stat: fs.Stats;
    try {
      stat = fs.statSync(override);
    } catch {
      throw new Error(`ARAN_CLIENT_BINARY points to a missing file: ${override}`);
    }
    if (!stat.isFile()) {
      throw new Error(`ARAN_CLIENT_BINARY does not point to a regular file: ${override}`);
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

  const version = validateVersion(options.version ?? getPackageVersion());
  const skipChecksum = process.env.ARAN_SKIP_CHECKSUM === "1";
  const embeddedHash = skipChecksum ? undefined : getEmbeddedExpectedSha256(version, target.fileName);
  const cacheDir = getCacheDir(version);
  const destPath = path.join(cacheDir, target.fileName);

  let existingStat: fs.Stats | undefined;
  try {
    existingStat = fs.lstatSync(destPath);
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code !== "ENOENT") {
      throw err;
    }
  }
  if (existingStat) {
    if (existingStat.isSymbolicLink()) {
      throw new Error(`Refusing to execute symlinked cached binary at ${destPath}`);
    }
    if (existingStat.isFile() && existingStat.size > 0) {
      if (!embeddedHash || fileSha256(destPath) === embeddedHash) {
        ensureExecutable(destPath, platform);
        return destPath;
      }
      // Corrupted or tampered cached binary: remove and re-download.
      fs.rmSync(destPath, { force: true });
    }
  }

  fs.mkdirSync(cacheDir, { recursive: true, mode: 0o700 });
  const baseUrl = getDownloadBaseUrl(version);
  const downloadUrl = `${baseUrl}/${target.fileName}`;

  if (!options.silent) {
    process.stderr.write(`[aran-cli-slim] Downloading ${target.fileName} (v${version}) from ${baseUrl}...\n`);
  }

  const [expectedHash, res] = await Promise.all([
    skipChecksum
      ? Promise.resolve(undefined)
      : embeddedHash
        ? Promise.resolve(embeddedHash)
        : fetchExpectedSha256(baseUrl, target.fileName),
    fetchBoundedBytes(downloadUrl, MAX_BINARY_BYTES, FETCH_TIMEOUT_MS),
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

  const buf = res.body;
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

  const tmpPath = path.join(
    cacheDir,
    `${target.fileName}.tmp-${process.pid}-${crypto.randomBytes(8).toString("hex")}`,
  );
  try {
    fs.writeFileSync(tmpPath, buf, { flag: "wx", mode: 0o700 });
    if (platform !== "win32") {
      fs.chmodSync(tmpPath, 0o755);
    }
    try {
      try {
        if (fs.lstatSync(destPath).isSymbolicLink()) {
          throw new Error(`Refusing to overwrite symlink at ${destPath}`);
        }
      } catch (lstatErr) {
        if ((lstatErr as NodeJS.ErrnoException)?.code !== "ENOENT") {
          throw lstatErr;
        }
      }
      fs.renameSync(tmpPath, destPath);
    } catch (renameErr) {
      // Another concurrent process may have placed destPath first.
      if (!fs.existsSync(destPath)) {
        throw renameErr;
      }
      const existingStat = fs.lstatSync(destPath);
      if (existingStat.isSymbolicLink() || !existingStat.isFile()) {
        throw new Error(`Cached binary path is not a regular file: ${destPath}`);
      }
      if (expectedHash && fileSha256(destPath) !== expectedHash) {
        throw new Error(`Concurrent cached binary at ${destPath} failed SHA-256 verification`);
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
