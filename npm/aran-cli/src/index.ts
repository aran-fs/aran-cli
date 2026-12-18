import { spawn, type SpawnOptions } from "node:child_process";
import os from "node:os";
import { getBinaryPath, PLATFORM_BINARIES, resolvePlatformTarget } from "./resolve.js";

export { getBinaryPath, PLATFORM_BINARIES, resolvePlatformTarget };
export type { PlatformBinaryTarget } from "./resolve.js";

export interface RunOptions {
  cwd?: string;
  env?: NodeJS.ProcessEnv;
  stdio?: SpawnOptions["stdio"];
}

function signalExitCode(signal: NodeJS.Signals): number {
  const num = os.constants.signals[signal];
  return typeof num === "number" ? 128 + num : 1;
}

export function runAranClient(
  args: string[] = process.argv.slice(2),
  options: RunOptions = {},
): Promise<number> {
  const binPath = getBinaryPath();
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
          // On Windows consoles and POSIX foreground TTYs, Ctrl+C is already
          // delivered by the OS to the child's process group; avoid double-signaling
          // so the Go binary can finish graceful unmount & shutdown.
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
