import fs from "node:fs";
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

const FALLBACK_KEYS: Record<string, string[]> = {
  "darwin-arm64": ["darwin-x64"],
  "win32-arm64": ["win32-x64"],
};

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const binariesDir = path.resolve(__dirname, "..", "binaries");

export function resolvePlatformTarget(
  platform: NodeJS.Platform = process.platform,
  arch: string = process.arch,
): PlatformBinaryTarget | undefined {
  return PLATFORM_BINARIES[`${platform}-${arch}`];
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

export function getBinaryPath(
  platform: NodeJS.Platform = process.platform,
  arch: string = process.arch,
): string {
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
  const primary = PLATFORM_BINARIES[key];
  if (!primary) {
    const supported = Object.keys(PLATFORM_BINARIES).join(", ");
    throw new Error(
      `Unsupported platform "${key}" for aran-cli. Supported targets: ${supported}. ` +
        `You can build aran-client from source with Go and set ARAN_CLIENT_BINARY=/path/to/aran-client.`,
    );
  }

  const candidates: PlatformBinaryTarget[] = [primary];
  for (const fbKey of FALLBACK_KEYS[key] ?? []) {
    const fb = PLATFORM_BINARIES[fbKey];
    if (fb) {
      candidates.push(fb);
    }
  }

  for (const target of candidates) {
    const candidatePath = path.join(binariesDir, target.fileName);
    if (fs.existsSync(candidatePath)) {
      ensureExecutable(candidatePath, platform);
      return candidatePath;
    }
  }

  throw new Error(
    `Missing bundled binary "${primary.fileName}" in ${binariesDir} for ${key}.\n` +
      `If running from a source checkout, run: node npm/scripts/build.mjs\n` +
      `Or set ARAN_CLIENT_BINARY=/path/to/aran-client.`,
  );
}
