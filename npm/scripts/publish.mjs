#!/usr/bin/env node
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { TARGETS } from "./build.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const mainPkgDir = path.resolve(__dirname, "..", "aran-cli");
const slimPkgDir = path.resolve(__dirname, "..", "aran-cli-slim");
const binariesDir = path.join(mainPkgDir, "binaries");

function parseArgs(argv) {
  const opts = {
    dryRun: false,
    tag: "",
    otp: "",
    registry: "https://registry.npmjs.org/",
    provenance: false,
    only: "all", // all | fat | slim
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
    } else if (a === "--only" && argv[i + 1]) {
      opts.only = argv[++i];
    }
  }
  return opts;
}

function resolveNpmTool() {
  if (process.platform !== "win32") {
    return { cmd: "npm", prefix: [] };
  }
  const nodeDir = path.dirname(process.execPath);
  const script = path.join(nodeDir, "node_modules", "npm", "bin", "npm-cli.js");
  if (fs.existsSync(script)) {
    return { cmd: process.execPath, prefix: [script] };
  }
  throw new Error(
    `Could not locate npm-cli.js next to ${process.execPath}; refusing to invoke npm.cmd via cmd.exe shell.`,
  );
}

function publishOne(pkgDir, opts) {
  const pkg = JSON.parse(fs.readFileSync(path.join(pkgDir, "package.json"), "utf8"));
  const args = ["publish", "--access", "public", "--registry", opts.registry];
  if (opts.dryRun) args.push("--dry-run");
  if (opts.tag) args.push("--tag", opts.tag);
  if (opts.otp) args.push("--otp", opts.otp);
  if (opts.provenance) args.push("--provenance");

  console.log(`\n[publish] ${pkg.name}@${pkg.version} (${opts.dryRun ? "dry-run" : opts.registry})`);
  const { cmd, prefix } = resolveNpmTool();
  execFileSync(cmd, [...prefix, ...args], { cwd: pkgDir, stdio: "inherit" });
}

function main() {
  const opts = parseArgs(process.argv.slice(2));

  if (opts.only === "all" || opts.only === "fat") {
    for (const t of TARGETS) {
      const binPath = path.join(binariesDir, t.fileName);
      if (!fs.existsSync(binPath)) {
        throw new Error(`Missing bundled binary ${t.fileName} in ${binariesDir}. Run: node npm/scripts/build.mjs`);
      }
    }
    publishOne(mainPkgDir, opts);
  }

  if (opts.only === "all" || opts.only === "slim") {
    if (!fs.existsSync(path.join(slimPkgDir, "dist", "cli.js"))) {
      throw new Error("Missing built aran-cli-slim launcher. Run: node npm/scripts/build.mjs");
    }
    publishOne(slimPkgDir, opts);
  }

  console.log(`\n[publish] Completed (${opts.dryRun ? "dry-run" : "live"}, scope=${opts.only}).`);
}

main();
