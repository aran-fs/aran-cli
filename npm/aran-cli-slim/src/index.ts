import { spawn, type SpawnOptions } from "node:child_process";
import os from "node:os";
import {
  ensureBinary,
  getCacheDir,
  getDownloadBaseUrl,
  getPackageVersion,
  PLATFORM_BINARIES,
  resolvePlatformTarget,
  type EnsureBinaryOptions,
} from "./resolve.js";

export {
  ensureBinary,
  getCacheDir,
  getDownloadBaseUrl,
  getPackageVersion,
  PLATFORM_BINARIES,
  resolvePlatformTarget,
};
export type { EnsureBinaryOptions, PlatformBinaryTarget } from "./resolve.js";

export interface RunOptions {
  cwd?: string;
  env?: NodeJS.ProcessEnv;
  stdio?: SpawnOptions["stdio"];
  silentDownload?: boolean;
}

function signalExitCode(signal: NodeJS.Signals): number {
  const num = os.constants.signals[signal];
  return typeof num === "number" ? 128 + num : 1;
}

export async function runAranClient(
  args: string[] = process.argv.slice(2),
  options: RunOptions = {},
): Promise<number> {
  const binPath = await ensureBinary({ silent: options.silentDownload });
  const isWindows = process.platform === "win32";

  return new Promise<number>((resolve, reject) => {
    const child = spawn(binPath, args, {
      cwd: options.cwd,
      env: options.env ?? process.env,
      stdio: options.stdio ?? "inherit",
      windowsHide: false,
    });

    const signalHandlers = new Map<NodeJS.Signals, () => void>();
    const signals: NodeJS.Signals[] = isWindows
      ? ["SIGINT", "SIGTERM"]
      : ["SIGINT", "SIGTERM", "SIGHUP"];

    for (const sig of signals) {
      const handler = (): void => {
        if (sig === "SIGINT" && (isWindows || process.stdin.isTTY)) {
          return;
        }
        try {
          child.kill(sig);
        } catch {
          // Ignore if child already exited.
        }
      };
      signalHandlers.set(sig, handler);
      process.on(sig, handler);
    }

    const cleanup = (): void => {
      for (const [sig, handler] of signalHandlers.entries()) {
        process.off(sig, handler);
      }
    };

    child.on("error", (err) => {
      cleanup();
      reject(err);
    });

    child.on("exit", (code, signal) => {
      cleanup();
      if (signal) {
        resolve(signalExitCode(signal));
      } else {
        resolve(code ?? 0);
      }
    });
  });
}
