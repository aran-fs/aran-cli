#!/usr/bin/env node
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import moduleApi from "node:module";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "..", "..");
const npmRoot = path.join(repoRoot, "npm");
const mainPkgDir = path.join(npmRoot, "aran-cli");
const platformsRoot = path.join(npmRoot, "platforms");

export const TARGETS = [
  { key: "win32-x64", dir: "cli-win32-x64", pkg: "@aran-fs/cli-win32-x64", os: "win32", cpu: "x64", goos: "windows", goarch: "amd64", binName: "aran-client.exe" },
  { key: "win32-arm64", dir: "cli-win32-arm64", pkg: "@aran-fs/cli-win32-arm64", os: "win32", cpu: "arm64", goos: "windows", goarch: "arm64", binName: "aran-client.exe" },
  { key: "darwin-x64", dir: "cli-darwin-x64", pkg: "@aran-fs/cli-darwin-x64", os: "darwin", cpu: "x64", goos: "darwin", goarch: "amd64", binName: "aran-client" },
  { key: "darwin-arm64", dir: "cli-darwin-arm64", pkg: "@aran-fs/cli-darwin-arm64", os: "darwin", cpu: "arm64", goos: "darwin", goarch: "arm64", binName: "aran-client" },
  { key: "linux-x64", dir: "cli-linux-x64", pkg: "@aran-fs/cli-linux-x64", os: "linux", cpu: "x64", goos: "linux", goarch: "amd64", binName: "aran-client" },
  { key: "linux-arm64", dir: "cli-linux-arm64", pkg: "@aran-fs/cli-linux-arm64", os: "linux", cpu: "arm64", goos: "linux", goarch: "arm64", binName: "aran-client" },
];

function parseArgs(argv) {
  const opts = {
    version: "",
    onlyCurrent: false,
    skipGo: false,
    prebuiltDir: "",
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
    }
  }
  return opts;
}

function readGoVersion() {
  const mainGo = fs.readFileSync(path.join(repoRoot, "cmd", "aran-cli", "main.go"), "utf8");
  const match = mainGo.match(/const\s+version\s*=\s*"([^"]+)"/);
  if (!match) {
    throw new Error("Could not find `const version = \"...\"` in cmd/aran-cli/main.go");
  }
  return match[1];
}

function compileTypeScriptLauncher() {
  const srcDir = path.join(mainPkgDir, "src");
  const distDir = path.join(mainPkgDir, "dist");
  const binDir = path.join(mainPkgDir, "bin");
  fs.mkdirSync(distDir, { recursive: true });
  fs.mkdirSync(binDir, { recursive: true });

  // Prefer tsc if available in PATH; otherwise use Node's built-in stripTypeScriptTypes (Node >= 22.13).
  let usedTsc = false;
  try {
    execFileSync(process.platform === "win32" ? "tsc.cmd" : "tsc", ["-p", path.join(mainPkgDir, "tsconfig.json")], {
      stdio: "inherit",
    });
    usedTsc = true;
  } catch {
    // Fall back to Node built-in type stripping.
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

  const binEntry = path.join(binDir, "aran-cli.js");
  fs.writeFileSync(binEntry, "#!/usr/bin/env node\nimport \"../dist/cli.js\";\n", "utf8");
  if (process.platform !== "win32") {
    fs.chmodSync(binEntry, 0o755);
  }
  console.log(`[build] Compiled TypeScript launcher (${usedTsc ? "tsc" : "node stripTypeScriptTypes"})`);
}

function syncMainPackageJson(version) {
  const pkgPath = path.join(mainPkgDir, "package.json");
  const pkg = JSON.parse(fs.readFileSync(pkgPath, "utf8"));
  pkg.version = version;
  pkg.optionalDependencies = {};
  for (const t of [...TARGETS].sort((a, b) => a.pkg.localeCompare(b.pkg))) {
    pkg.optionalDependencies[t.pkg] = version;
  }
  fs.writeFileSync(pkgPath, JSON.stringify(pkg, null, 2) + "\n", "utf8");
  console.log(`[build] Synced npm/aran-cli/package.json -> v${version}`);
}

function buildTarget(target, version, opts) {
  const pkgDir = path.join(platformsRoot, target.dir);
  const binDir = path.join(pkgDir, "bin");
  const outBin = path.join(binDir, target.binName);
  fs.mkdirSync(binDir, { recursive: true });

  if (opts.prebuiltDir) {
    const candidateNames = [
      `aran-client-${target.goos}-${target.goarch}${target.goos === "windows" ? ".exe" : ""}`,
      `aran-cli-${target.goos}-${target.goarch}${target.goos === "windows" ? ".exe" : ""}`,
    ];
    const found = candidateNames.map((n) => path.join(opts.prebuiltDir, n)).find((p) => fs.existsSync(p));
    if (!found) {
      throw new Error(`Missing prebuilt binary for ${target.key} in ${opts.prebuiltDir} (tried ${candidateNames.join(", ")})`);
    }
    fs.copyFileSync(found, outBin);
    console.log(`[build] Copied prebuilt ${path.basename(found)} -> ${path.relative(repoRoot, outBin)}`);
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
      ["build", "-trimpath", "-ldflags=-s -w", "-o", outBin, "./cmd/aran-cli"],
      { cwd: repoRoot, env, stdio: "inherit" },
    );
  }

  if (process.platform !== "win32" && fs.existsSync(outBin)) {
    fs.chmodSync(outBin, 0o755);
  }

  const pkgJson = {
    name: target.pkg,
    version,
    description: `Prebuilt aran-client binary for ${target.key} (used by aran-cli)`,
    license: "MIT",
    os: [target.os],
    cpu: [target.cpu],
    files: ["bin/", "README.md"],
    repository: {
      type: "git",
      url: "git+https://github.com/aran-fs/aran-cli.git",
    },
  };
  fs.writeFileSync(path.join(pkgDir, "package.json"), JSON.stringify(pkgJson, null, 2) + "\n", "utf8");
  fs.writeFileSync(
    path.join(pkgDir, "README.md"),
    `# ${target.pkg}\n\nPlatform binary package (${target.key}) for [aran-cli](https://www.npmjs.com/package/aran-cli).\n\nInstall and run via:\n\n\`\`\`bash\nnpx aran-cli\n\`\`\`\n`,
    "utf8",
  );
}

function main() {
  const opts = parseArgs(process.argv.slice(2));
  const version = opts.version || readGoVersion();

  compileTypeScriptLauncher();
  syncMainPackageJson(version);

  const selected = opts.onlyCurrent
    ? TARGETS.filter((t) => t.key === `${process.platform}-${process.arch}`)
    : TARGETS;

  if (selected.length === 0) {
    throw new Error(`Current platform ${process.platform}-${process.arch} is not in TARGETS`);
  }

  for (const target of selected) {
    buildTarget(target, version, opts);
  }

  console.log(`[build] Done (v${version}, ${selected.length} platform package(s) ready).`);
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main();
}
