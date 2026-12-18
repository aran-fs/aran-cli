#!/usr/bin/env node
import crypto from "node:crypto";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import moduleApi from "node:module";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "..", "..");
const mainPkgDir = path.join(repoRoot, "npm", "aran-cli");
const slimPkgDir = path.join(repoRoot, "npm", "aran-cli-slim");
const binariesDir = path.join(mainPkgDir, "binaries");

export const TARGETS = [
  { key: "win32-x64", goos: "windows", goarch: "amd64", fileName: "aran-client-windows-amd64.exe" },
  { key: "win32-arm64", goos: "windows", goarch: "arm64", fileName: "aran-client-windows-arm64.exe" },
  { key: "darwin-x64", goos: "darwin", goarch: "amd64", fileName: "aran-client-darwin-amd64" },
  { key: "darwin-arm64", goos: "darwin", goarch: "arm64", fileName: "aran-client-darwin-arm64" },
  { key: "linux-x64", goos: "linux", goarch: "amd64", fileName: "aran-client-linux-amd64" },
  { key: "linux-arm64", goos: "linux", goarch: "arm64", fileName: "aran-client-linux-arm64" },
];

function parseArgs(argv) {
  const opts = {
    version: "",
    onlyCurrent: false,
    skipGo: false,
    prebuiltDir: "",
    checksumsOut: "",
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--only-current") {
      opts.onlyCurrent = true;
    } else if (a === "--skip-go") {
      opts.skipGo = true;
    } else if (a === "--version" && argv[i + 1]) {
      opts.version = argv[++i].replace(/^v/, "");
    } else if (a === "--prebuilt-dir" && argv[i + 1]) {
      opts.prebuiltDir = path.resolve(argv[++i]);
    } else if (a === "--checksums-out" && argv[i + 1]) {
      opts.checksumsOut = path.resolve(argv[++i]);
    }
  }
  return opts;
}

function readGoVersion() {
  const mainGo = fs.readFileSync(path.join(repoRoot, "cmd", "aran-cli", "main.go"), "utf8");
  const match = mainGo.match(/(?:const|var)\s+version\s*=\s*"([^"]+)"/);
  if (!match) {
    throw new Error("Could not find `const version = \"...\"` in cmd/aran-cli/main.go");
  }
  return match[1];
}

function compilePackageLauncher(pkgDir, binFileName) {
  const srcDir = path.join(pkgDir, "src");
  const distDir = path.join(pkgDir, "dist");
  const binDir = path.join(pkgDir, "bin");
  fs.mkdirSync(distDir, { recursive: true });
  fs.mkdirSync(binDir, { recursive: true });

  let usedTsc = false;
  try {
    execFileSync(process.platform === "win32" ? "tsc.cmd" : "tsc", ["-p", path.join(pkgDir, "tsconfig.json")], {
      stdio: "inherit",
    });
    usedTsc = true;
  } catch {
    // Fall back to Node built-in type stripping (Node >= 22.13).
  }

  if (!usedTsc) {
    if (typeof moduleApi.stripTypeScriptTypes !== "function") {
      throw new Error(
        "TypeScript compiler `tsc` not found and this Node version lacks module.stripTypeScriptTypes. " +
          "Install TypeScript or run with Node >= 22.13.",
      );
    }
    for (const file of ["resolve.ts", "index.ts", "cli.ts"]) {
      const tsSource = fs.readFileSync(path.join(srcDir, file), "utf8");
      const jsSource = moduleApi.stripTypeScriptTypes(tsSource, { mode: "strip" });
      fs.writeFileSync(path.join(distDir, file.replace(/\.ts$/, ".js")), jsSource, "utf8");
    }
  }

  const binEntry = path.join(binDir, binFileName);
  fs.writeFileSync(binEntry, "#!/usr/bin/env node\nimport \"../dist/cli.js\";\n", "utf8");
  if (process.platform !== "win32") {
    fs.chmodSync(binEntry, 0o755);
  }
  console.log(`[build] Compiled ${path.basename(pkgDir)} TS launcher (${usedTsc ? "tsc" : "node stripTypeScriptTypes"})`);
}

function syncPackageJson(pkgDir, version) {
  const pkgPath = path.join(pkgDir, "package.json");
  const pkg = JSON.parse(fs.readFileSync(pkgPath, "utf8"));
  pkg.version = version;
  delete pkg.optionalDependencies;
  fs.writeFileSync(pkgPath, JSON.stringify(pkg, null, 2) + "\n", "utf8");
  console.log(`[build] Synced ${path.relative(repoRoot, pkgPath)} -> v${version}`);
}

const SEMVER_RE = /^[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z]+)*$/;

function validateVersion(version) {
  if (!SEMVER_RE.test(version)) {
    throw new Error(`Invalid version string: ${JSON.stringify(version)}`);
  }
  return version;
}

function buildTarget(target, opts, version) {
  fs.mkdirSync(binariesDir, { recursive: true });
  const outBin = path.join(binariesDir, target.fileName);

  if (opts.prebuiltDir) {
    const found = path.join(opts.prebuiltDir, target.fileName);
    if (!fs.existsSync(found)) {
      throw new Error(`Missing prebuilt binary ${target.fileName} in ${opts.prebuiltDir}`);
    }
    fs.copyFileSync(found, outBin);
    console.log(`[build] Copied prebuilt ${target.fileName} -> ${path.relative(repoRoot, outBin)}`);
  } else if (!opts.skipGo) {
    console.log(`[build] go build ${target.goos}/${target.goarch} -> ${path.relative(repoRoot, outBin)}`);
    const env = {
      ...process.env,
      CGO_ENABLED: "0",
      GOOS: target.goos,
      GOARCH: target.goarch,
    };
    execFileSync(
      "go",
      ["build", "-trimpath", `-ldflags=-s -w -X main.version=${version}`, "-o", outBin, "./cmd/aran-cli"],
      { cwd: repoRoot, env, stdio: "inherit" },
    );
  }

  if (process.platform !== "win32" && fs.existsSync(outBin)) {
    fs.chmodSync(outBin, 0o755);
  }
}

function computeChecksums(targets) {
  const map = {};
  for (const target of targets) {
    const binPath = path.join(binariesDir, target.fileName);
    if (!fs.existsSync(binPath)) continue;
    map[target.fileName] = crypto.createHash("sha256").update(fs.readFileSync(binPath)).digest("hex");
  }
  return map;
}

function writeChecksums(targets, outPath) {
  const map = computeChecksums(targets);
  const lines = Object.entries(map).map(([fileName, hash]) => `${hash}  ${fileName}`);
  if (lines.length > 0) {
    fs.mkdirSync(path.dirname(outPath), { recursive: true });
    fs.writeFileSync(outPath, lines.join("\n") + "\n", "utf8");
    console.log(`[build] Wrote ${lines.length} SHA-256 checksum(s) -> ${path.relative(repoRoot, outPath)}`);
  }
}

function writeEmbeddedSlimChecksums(targets, version) {
  const map = computeChecksums(targets);
  if (Object.keys(map).length === 0) return;
  const outPath = path.join(slimPkgDir, "dist", "checksums.json");
  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  fs.writeFileSync(outPath, JSON.stringify({ version, sha256: map }, null, 2) + "\n", "utf8");
  console.log(
    `[build] Embedded ${Object.keys(map).length} SHA-256 checksum(s) -> ${path.relative(repoRoot, outPath)}`,
  );
}

function main() {
  const opts = parseArgs(process.argv.slice(2));
  const version = validateVersion(opts.version || readGoVersion());

  compilePackageLauncher(mainPkgDir, "aran-cli.js");
  compilePackageLauncher(slimPkgDir, "aran-cli-slim.js");
  syncPackageJson(mainPkgDir, version);
  syncPackageJson(slimPkgDir, version);

  if (!opts.skipGo && !opts.onlyCurrent) {
    fs.rmSync(binariesDir, { recursive: true, force: true });
  }

  const selected = opts.onlyCurrent
    ? TARGETS.filter((t) => t.key === `${process.platform}-${process.arch}`)
    : TARGETS;

  if (selected.length === 0) {
    throw new Error(`Current platform ${process.platform}-${process.arch} is not in TARGETS`);
  }

  for (const target of selected) {
    buildTarget(target, opts, version);
  }

  writeEmbeddedSlimChecksums(selected, version);

  if (opts.checksumsOut) {
    writeChecksums(selected, opts.checksumsOut);
  }

  console.log(`[build] Done (v${version}, ${selected.length} bundled binary/binaries + slim launcher ready).`);
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main();
}
