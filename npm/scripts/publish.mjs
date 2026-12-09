#!/usr/bin/env node
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { TARGETS } from "./build.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const npmRoot = path.resolve(__dirname, "..");
const mainPkgDir = path.join(npmRoot, "aran-cli");
const platformsRoot = path.join(npmRoot, "platforms");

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

function npmPublish(pkgDir, opts) {
  const pkg = JSON.parse(fs.readFileSync(path.join(pkgDir, "package.json"), "utf8"));
  const args = ["publish", "--access", "public", "--registry", opts.registry];
  if (opts.dryRun) args.push("--dry-run");
  if (opts.tag) args.push("--tag", opts.tag);
  if (opts.otp) args.push("--otp", opts.otp);
  if (opts.provenance) args.push("--provenance");

  console.log(`\n[publish] ${pkg.name}@${pkg.version} (${opts.dryRun ? "dry-run" : opts.registry})`);
  const npmCmd = process.platform === "win32" ? "npm.cmd" : "npm";
  execFileSync(npmCmd, args, { cwd: pkgDir, stdio: "inherit", shell: process.platform === "win32" });
}

function main() {
  const opts = parseArgs(process.argv.slice(2));
  const mainPkg = JSON.parse(fs.readFileSync(path.join(mainPkgDir, "package.json"), "utf8"));

  // Validate all platform packages and binaries exist before publishing anything.
  for (const t of TARGETS) {
    const dir = path.join(platformsRoot, t.dir);
    const binPath = path.join(dir, "bin", t.binName);
    const pkgPath = path.join(dir, "package.json");
    if (!fs.existsSync(pkgPath) || !fs.existsSync(binPath)) {
      throw new Error(`Missing staged package/binary for ${t.pkg}. Run: node npm/scripts/build.mjs`);
    }
    const subPkg = JSON.parse(fs.readFileSync(pkgPath, "utf8"));
    if (subPkg.version !== mainPkg.version) {
      throw new Error(`Version mismatch: ${t.pkg}@${subPkg.version} vs aran-cli@${mainPkg.version}`);
    }
  }

  // Publish platform binary packages first so optionalDependencies resolve immediately.
  for (const t of TARGETS) {
    npmPublish(path.join(platformsRoot, t.dir), opts);
  }
  npmPublish(mainPkgDir, opts);

  console.log(`\n[publish] Completed (${opts.dryRun ? "dry-run" : "live"}) for aran-cli@${mainPkg.version}.`);
}

main();
