import type { SpawnOptions } from "node:child_process";

export interface PlatformBinaryTarget {
  readonly fileName: string;
  readonly os: NodeJS.Platform;
  readonly cpu: string;
}

export declare const PLATFORM_BINARIES: Record<string, PlatformBinaryTarget>;

export declare function getPackageVersion(): string;
export declare function getCacheDir(version?: string): string;
export declare function getDownloadBaseUrl(version?: string): string;

export declare function resolvePlatformTarget(
  platform?: NodeJS.Platform,
  arch?: string,
): PlatformBinaryTarget | undefined;

export interface EnsureBinaryOptions {
  platform?: NodeJS.Platform;
  arch?: string;
  version?: string;
  silent?: boolean;
}

export declare function ensureBinary(options?: EnsureBinaryOptions): Promise<string>;

export interface RunOptions {
  cwd?: string;
  env?: NodeJS.ProcessEnv;
  stdio?: SpawnOptions["stdio"];
  silentDownload?: boolean;
}

export declare function runAranClient(
  args?: string[],
  options?: RunOptions,
): Promise<number>;
