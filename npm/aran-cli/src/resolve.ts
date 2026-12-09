import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";

export interface PlatformPackageTarget {
  readonly pkg: string;
  readonly binRelPath: string;
  readonly os: NodeJS.Platform;
  readonly cpu: string;
}

export const PLATFORM_PACKAGES: Record<string, PlatformPackageTarget> = {
  "win32-x64": {
    pkg: "@aran-fs/cli-win32-x64",
    binRelPath: "bin/aran-client.exe",
    os: "win32",
    cpu: "x64",
  },
  "win32-arm64": {
    pkg: "@aran-fs/cli-win32-arm64",
    binRelPath: "bin/aran-client.exe",
    os: "win32",
    cpu: "arm64",
  },
  "darwin-x64": {
    pkg: "@aran-fs/cli-darwin-x64",
    binRelPath: "bin/aran-client",
    os: "darwin",
    cpu: "x64",
  },
  "darwin-arm64": {
    pkg: "@aran-fs/cli-darwin-arm64",
    binRelPath: "bin/aran-client",
    os: "darwin",
    cpu: "arm64",
  },
  "linux-x64": {
    pkg: "@aran-fs/cli-linux-x64",
    binRelPath: "bin/aran-client",
    os: "linux",
    cpu: "x64",
  },
  "linux-arm64": {
    pkg: "@aran-fs/cli-linux-arm64",
    binRelPath: "bin/aran-client",
    os: "linux",
    cpu: "arm64",
  },
};

const FALLBACK_KEYS: Record<string, string[]> = {
  "darwin-arm64": ["darwin-x64"],
  "win32-arm64": ["win32-x64"],
};

const require = createRequire(import.meta.url);

export function resolvePlatformTarget(
  platform: NodeJS.Platform = process.platform,
  arch: string = process.arch,
): PlatformPackageTarget | undefined {
  return PLATFORM_PACKAGES[`${platform}-${arch}`];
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
      // Ignore if the package directory is read-only; spawn will report any real permission issue.
    }
  }
}

function tryResolvePackageBinary(target: PlatformPackageTarget): string | undefined {
  try {
    const pkgJsonPath = require.resolve(`${target.pkg}/package.json`);
    const binPath = path.join(path.dirname(pkgJsonPath), target.binRelPath);
    if (fs.existsSync(binPath)) {
      return binPath;
    }
  } catch {
    // Package not installed.
  }
  return undefined;
}

export function getBinaryPath(
  platform: NodeJS.Platform = process.platform,
  arch: string = process.arch,
): string {
  const override = process.env.ARAN_CLIENT_BINARY?.trim();
  if (override) {
    if (!fs.existsSync(override)) {
      throw new Error(`ARAN_CLIENT_BINARY points to a missing file: ${override}`);
    }
    ensureExecutable(override, platform);
    return override;
  }

  const key = `${platform}-${arch}`;
  const primary = PLATFORM_PACKAGES[key];
  if (!primary) {
    const supported = Object.keys(PLATFORM_PACKAGES).join(", ");
    throw new Error(
      `Unsupported platform "${key}" for aran-cli. Supported targets: ${supported}. ` +
        `You can build aran-client from source with Go and point ARAN_CLIENT_BINARY to it.`,
    );
  }

  const candidates: PlatformPackageTarget[] = [primary];
  for (const fbKey of FALLBACK_KEYS[key] ?? []) {
    const fb = PLATFORM_PACKAGES[fbKey];
    if (fb) {
      candidates.push(fb);
    }
  }

  for (const target of candidates) {
    const resolved = tryResolvePackageBinary(target);
    if (resolved) {
      ensureExecutable(resolved, platform);
      return resolved;
    }
  }

  throw new Error(
    `Could not find prebuilt binary package "${primary.pkg}" for ${key}.\n` +
      `This usually happens if optionalDependencies were disabled (e.g. --no-optional / --omit=optional).\n` +
      `Fix:\n` +
      `  1. Re-run without --no-optional: npx aran-cli ...\n` +
      `  2. Or install the platform package explicitly: npm install ${primary.pkg}\n` +
      `  3. Or set ARAN_CLIENT_BINARY=/path/to/aran-client`,
  );
}
