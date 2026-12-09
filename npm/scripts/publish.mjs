#!/usr/bin/env node
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { TARGETS } from "./build.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const mainPkgDir = path.resolve(__dirname, "..", "aran-cli");
const binariesDir = path.join(mainPkgDir, "binaries");

function parseArgs(argv) {
  const opts = {
    dryRun: false,
    tag: "",
    otp: "",
    registry: "https://registry.npmjs.org/",
    provenance: false,
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--dry-run") {
      opts.dryRun = true;
    } else if (a === "--provenance") {
      opts.provenance = true;
    } else if (a === "--tag" && argv[i + 1]) {
      opts.tag = argv[++i];
    } else if (a === "--otp" && argv[i + 1]) {
      opts.otp = argv[++i];
    } else if (a === "--registry" && argv[i + 1]) {
      opts.registry = argv[++i];
    }
  }
  return opts;
}

function main() {
  const opts = parseArgs(process.argv.slice(2));
  const pkg = JSON.parse(fs.readFileSync(path.join(mainPkgDir, "package.json"), "utf8"));

  for (const t of TARGETS) {
    const binPath = path.join(binariesDir, t.fileName);
    if (!fs.existsSync(binPath)) {
      throw new Error(`Missing bundled binary ${t.fileName} in ${binariesDir}. Run: node npm/scripts/build.mjs`);
    }
  }

  const args = ["publish", "--access", "public", "--registry", opts.registry];
  if (opts.dryRun) args.push("--dry-run");
  if (opts.tag) args.push("--tag", opts.tag);
  if (opts.otp) args.push("--otp", opts.otp);
  if (opts.provenance) args.push("--provenance");

  console.log(`\n[publish] ${pkg.name}@${pkg.version} (${opts.dryRun ? "dry-run" : opts.registry})`);
  const npmCmd = process.platform === "win32" ? "npm.cmd" : "npm";
  execFileSync(npmCmd, args, { cwd: mainPkgDir, stdio: "inherit", shell: process.platform === "win32" });
  console.log(`\n[publish] Completed (${opts.dryRun ? "dry-run" : "live"}) for ${pkg.name}@${pkg.version}.`);
}

main();
