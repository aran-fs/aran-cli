#!/usr/bin/env node
import crypto from "node:crypto";
import { execFile, execFileSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { TARGETS } from "./build.mjs";

const execFileAsync = promisify(execFile);

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const mainPkgDir = path.resolve(__dirname, "..", "aran-cli");
const slimPkgDir = path.resolve(__dirname, "..", "aran-cli-slim");
const binariesDir = path.join(mainPkgDir, "binaries");

function resolveNpmTool(tool) {
  if (process.platform !== "win32") {
    return { cmd: tool, prefix: [] };
  }
  const nodeDir = path.dirname(process.execPath);
  const script = path.join(nodeDir, "node_modules", "npm", "bin", `${tool}-cli.js`);
  if (fs.existsSync(script)) {
    return { cmd: process.execPath, prefix: [script] };
  }
  return { cmd: `${tool}.cmd`, prefix: [] };
}

function runNpmTool(tool, args, opts = {}) {
  const { cmd, prefix } = resolveNpmTool(tool);
  return execFileSync(cmd, [...prefix, ...args], {
    encoding: "utf8",
    shell: process.platform === "win32" && /\.cmd$/i.test(cmd),
    ...opts,
  });
}

async function runNpmToolAsync(tool, args, opts = {}) {
  const { cmd, prefix } = resolveNpmTool(tool);
  const { stdout } = await execFileAsync(cmd, [...prefix, ...args], {
    encoding: "utf8",
    shell: process.platform === "win32" && /\.cmd$/i.test(cmd),
    ...opts,
  });
  return stdout;
}

function packToDir(pkgDir, destDir) {
  const out = runNpmTool("npm", ["pack", "--pack-destination", destDir], { cwd: pkgDir });
  const tgzName = out.trim().split(/\r?\n/).pop().trim();
  return path.join(destDir, tgzName);
}

async function startMockReleaseServer(binPath, fileName) {
  const binData = fs.readFileSync(binPath);
  const sha256 = crypto.createHash("sha256").update(binData).digest("hex");
  const checksums = `${sha256}  ${fileName}\n`;
  let binDownloads = 0;

  const server = http.createServer((req, res) => {
    if (req.url === `/${fileName}`) {
      binDownloads++;
      res.writeHead(200, { "Content-Type": "application/octet-stream", "Content-Length": binData.length });
      res.end(binData);
      return;
    }
    if (req.url === "/SHA256SUMS.txt") {
      res.writeHead(200, { "Content-Type": "text/plain" });
      res.end(checksums);
      return;
    }
    res.writeHead(404);
    res.end("not found");
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address();
  return {
    baseUrl: `http://127.0.0.1:${addr.port}`,
    getDownloadCount: () => binDownloads,
    close: () => new Promise((resolve) => server.close(resolve)),
  };
}

async function main() {
  const currentKey = `${process.platform}-${process.arch}`;
  const target = TARGETS.find((t) => t.key === currentKey);
  if (!target) {
    throw new Error(`Unsupported host platform for verification: ${currentKey}`);
  }

  const builtBin = path.join(binariesDir, target.fileName);
  if (!fs.existsSync(builtBin)) {
    throw new Error(`Missing built binary ${target.fileName}. Run: node npm/scripts/build.mjs --only-current`);
  }

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "aran-cli-verify-"));
  const packDir = path.join(tmpDir, "packs");
  const fatDir = path.join(tmpDir, "consumer-fat");
  const slimDir = path.join(tmpDir, "consumer-slim");
  const slimCacheDir = path.join(tmpDir, "slim-cache");
  fs.mkdirSync(packDir, { recursive: true });
  fs.mkdirSync(fatDir, { recursive: true });
  fs.mkdirSync(slimDir, { recursive: true });

  const mockSrv = await startMockReleaseServer(builtBin, target.fileName);

  try {
    // 1. Verify self-contained fat package (aran-cli)
    const fatTgz = packToDir(mainPkgDir, packDir);
    console.log(`[verify] Packed fat package: ${path.basename(fatTgz)}`);
    fs.writeFileSync(
      path.join(fatDir, "package.json"),
      JSON.stringify({ name: "aran-cli-fat-smoke", private: true, type: "module" }, null, 2),
      "utf8",
    );
    runNpmTool("npm", ["install", "--no-audit", "--no-fund", "--offline", fatTgz], { cwd: fatDir, stdio: "inherit" });

    const verOut = runNpmTool("npx", ["--no-install", "aran-cli", "--version"], { cwd: fatDir }).trim();
    console.log(`[verify] npx aran-cli --version => ${verOut}`);
    if (!verOut.includes("aran-client")) {
      throw new Error(`Unexpected fat --version output: ${verOut}`);
    }
    const aliasOut = runNpmTool("npx", ["--no-install", "aran-client", "--version"], { cwd: fatDir }).trim();
    if (aliasOut !== verOut) {
      throw new Error(`Fat alias mismatch: ${aliasOut} != ${verOut}`);
    }

    // 2. Verify slim package (aran-cli-slim) with mock GitHub Release + SHA-256 + local cache reuse
    const slimTgz = packToDir(slimPkgDir, packDir);
    console.log(`[verify] Packed slim package: ${path.basename(slimTgz)}`);
    fs.writeFileSync(
      path.join(slimDir, "package.json"),
      JSON.stringify({ name: "aran-cli-slim-smoke", private: true, type: "module" }, null, 2),
      "utf8",
    );
    runNpmTool("npm", ["install", "--no-audit", "--no-fund", "--offline", slimTgz], { cwd: slimDir, stdio: "inherit" });

    const slimEnv = {
      ...process.env,
      ARAN_DOWNLOAD_BASE_URL: mockSrv.baseUrl,
      ARAN_CACHE_DIR: slimCacheDir,
    };
    const slimOut1 = (await runNpmToolAsync("npx", ["--no-install", "aran-cli-slim", "--version"], {
      cwd: slimDir,
      env: slimEnv,
    })).trim();
    console.log(`[verify] npx aran-cli-slim --version (1st run, download + SHA-256) => ${slimOut1}`);
    if (slimOut1 !== verOut) {
      throw new Error(`Slim output mismatch: ${slimOut1} != ${verOut}`);
    }

    const slimOut2 = (await runNpmToolAsync("npx", ["--no-install", "aran-cli-slim", "--version"], {
      cwd: slimDir,
      env: slimEnv,
    })).trim();
    console.log(`[verify] npx aran-cli-slim --version (2nd run, cached) => ${slimOut2}`);
    if (slimOut2 !== verOut || mockSrv.getDownloadCount() !== 1) {
      throw new Error(`Expected exactly 1 binary download (cache hit on 2nd run), got ${mockSrv.getDownloadCount()}`);
    }

    console.log("[verify] All fat (aran-cli) + slim (aran-cli-slim) smoke tests PASSED!");
  } finally {
    await mockSrv.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
