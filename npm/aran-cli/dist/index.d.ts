import type { SpawnOptions } from "node:child_process";

export interface PlatformBinaryTarget {
  readonly fileName: string;
  readonly os: NodeJS.Platform;
  readonly cpu: string;
}

export declare const PLATFORM_BINARIES: Record<string, PlatformBinaryTarget>;

export declare function resolvePlatformTarget(
  platform?: NodeJS.Platform,
  arch?: string,
): PlatformBinaryTarget | undefined;

export declare function getBinaryPath(
  platform?: NodeJS.Platform,
  arch?: string,
): string;

export interface RunOptions {
  cwd?: string;
  env?: NodeJS.ProcessEnv;
  stdio?: SpawnOptions["stdio"];
}

export declare function runAranClient(
  args?: string[],
  options?: RunOptions,
): Promise<number>;
