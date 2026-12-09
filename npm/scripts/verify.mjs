#!/usr/bin/env node
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { TARGETS } from "./build.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const mainPkgDir = path.resolve(__dirname, "..", "aran-cli");
const binariesDir = path.join(mainPkgDir, "binaries");

function runCmd(cmd, args, opts = {}) {
  const isWin = process.platform === "win32";
  return execFileSync(cmd, args, {
    encoding: "utf8",
    shell: isWin && /\.(cmd|bat)$/i.test(cmd),
    ...opts,
  });
}

function packToDir(pkgDir, destDir) {
  const npmCmd = process.platform === "win32" ? "npm.cmd" : "npm";
  const out = runCmd(npmCmd, ["pack", "--pack-destination", destDir], { cwd: pkgDir });
  const tgzName = out.trim().split(/\r?\n/).pop().trim();
  return path.join(destDir, tgzName);
}

function main() {
  const currentKey = `${process.platform}-${process.arch}`;
  const target = TARGETS.find((t) => t.key === currentKey);
  if (!target) {
    throw new Error(`Unsupported host platform for verification: ${currentKey}`);
  }

  if (!fs.existsSync(path.join(binariesDir, target.fileName))) {
    throw new Error(`Missing built binary ${target.fileName}. Run: node npm/scripts/build.mjs --only-current`);
  }

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "aran-cli-verify-"));
  const packDir = path.join(tmpDir, "packs");
  const testDir = path.join(tmpDir, "consumer");
  fs.mkdirSync(packDir, { recursive: true });
  fs.mkdirSync(testDir, { recursive: true });

  try {
    const mainTgz = packToDir(mainPkgDir, packDir);
    console.log(`[verify] Packed single self-contained package: ${path.basename(mainTgz)}`);

    fs.writeFileSync(
      path.join(testDir, "package.json"),
      JSON.stringify({ name: "aran-cli-smoke-test", private: true, type: "module" }, null, 2),
      "utf8",
    );

    const npmCmd = process.platform === "win32" ? "npm.cmd" : "npm";
    const npxCmd = process.platform === "win32" ? "npx.cmd" : "npx";

    runCmd(npmCmd, ["install", "--no-audit", "--no-fund", "--offline", mainTgz], {
      cwd: testDir,
      stdio: "inherit",
    });

    const verOut = runCmd(npxCmd, ["--no-install", "aran-cli", "--version"], { cwd: testDir }).trim();
    console.log(`[verify] npx aran-cli --version => ${verOut}`);
    if (!verOut.includes("aran-client")) {
      throw new Error(`Unexpected --version output: ${verOut}`);
    }

    const aliasOut = runCmd(npxCmd, ["--no-install", "aran-client", "--version"], { cwd: testDir }).trim();
    console.log(`[verify] npx aran-client --version => ${aliasOut}`);
    if (aliasOut !== verOut) {
      throw new Error(`Alias mismatch: ${aliasOut} != ${verOut}`);
    }

    const helpOut = runCmd(npxCmd, ["--no-install", "aran-cli", "help"], { cwd: testDir });
    if (!helpOut.includes("aran-client")) {
      throw new Error("Unexpected help output");
    }

    const apiOut = runCmd(
      process.execPath,
      ["-e", "import('aran-cli').then(m => console.log(m.getBinaryPath()))"],
      { cwd: testDir },
    ).trim();
    console.log(`[verify] programmatic getBinaryPath() => ${apiOut}`);
    if (!fs.existsSync(apiOut)) {
      throw new Error(`Resolved binary does not exist: ${apiOut}`);
    }

    console.log("[verify] Single-package npm / npx smoke tests PASSED!");
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

main();
