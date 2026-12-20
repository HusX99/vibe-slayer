"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { execFileSync } = require("node:child_process");

const ROOT = path.resolve(__dirname, "..");

function read(rel) {
  return fs.readFileSync(path.join(ROOT, rel), "utf8");
}

function listWorkflows() {
  const dir = path.join(ROOT, ".github", "workflows");
  return fs
    .readdirSync(dir)
    .filter((f) => f.endsWith(".yml") || f.endsWith(".yaml"))
    .sort()
    .map((f) => ({ name: f, text: read(path.join(".github", "workflows", f)) }));
}

function indentOf(line) {
  return line.length - line.trimStart().length;
}

function extractJob(yaml, jobId) {
  const lines = yaml.split(/\r?\n/);
  const header = `  ${jobId}:`;
  const start = lines.findIndex((l) => l === header);
  assert.ok(start !== -1, `Missing job '${jobId}'`);
  let end = lines.length;
  for (let i = start + 1; i < lines.length; i++) {
    const l = lines[i];
    if (/^  [A-Za-z0-9_-]+:/.test(l) || /^[A-Za-z0-9_-]+:/.test(l)) {
      end = i;
      break;
    }
  }
  const body = lines.slice(start + 1, end).join("\n");
  assert.ok(body.length > 50, `Job '${jobId}' body unexpectedly empty`);
  return body;
}

function extractOnHeader(yaml) {
  const m = yaml.match(/^on:\r?\n([\s\S]*?)(?=^[a-zA-Z0-9_-]+:)/m);
  assert.ok(m, "Workflow must contain top-level on: block");
  return m[1];
}

function extractStepsUsing(section, actionPrefix) {
  const lines = section.split(/\r?\n/);
  const steps = [];
  for (let i = 0; i < lines.length; i++) {
    const m = lines[i].match(/^(\s*)(?:-\s*)?uses:\s*['"]?([^\s'"#]+)['"]?/);
    if (!m || !m[2].startsWith(actionPrefix)) continue;
    const isListItem = /^\s*-\s+uses:/.test(lines[i]);
    const stepIndent = isListItem ? m[1].length : Math.max(0, m[1].length - 2);
    let end = lines.length;
    for (let j = i + 1; j < lines.length; j++) {
      const l = lines[j];
      const trimmed = l.trim();
      if (!trimmed || trimmed.startsWith("#")) continue;
      if (indentOf(l) <= stepIndent) {
        end = j;
        break;
      }
    }
    steps.push(lines.slice(i, end).join("\n"));
  }
  return steps;
}

test("GitHub Actions workflows enforce SHA pinning, persist-credentials:false, permissions, concurrency, and safe expressions", () => {
  const workflows = listWorkflows();
  assert.ok(workflows.length >= 3, "Expected ci.yml, security.yml, release.yml");

  for (const { name, text } of workflows) {
    assert.match(text, /^permissions:\r?\n\s+contents:\s*read\b/m, `${name} must declare least-privilege top-level permissions`);
    assert.doesNotMatch(text, /\bwrite-all\b/, `${name} must never grant write-all permissions`);
    assert.match(text, /^concurrency:/m, `${name} must declare a concurrency block`);

    const lines = text.split(/\r?\n/);
    let inRunBlock = false;
    let runIndent = 0;

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      const trimmed = line.trim();
      const ind = indentOf(line);

      if (inRunBlock) {
        if (trimmed && ind <= runIndent) {
          inRunBlock = false;
        } else {
          assert.doesNotMatch(
            line,
            /\$\{\{\s*(?:github\.event\.|github\.head_ref\b)/,
            `${name}:${i + 1} must not interpolate untrusted GitHub context directly inside run:`
          );
        }
      }

      if (!inRunBlock && /^\s*(?:-\s*)?run:\s*[|>][-+]?\s*(?:#.*)?$/.test(line)) {
        inRunBlock = true;
        runIndent = /^\s*-\s+run:/.test(line) ? ind + 2 : ind;
      } else if (!inRunBlock && /^\s*(?:-\s*)?run:\s*\S/.test(line)) {
        assert.doesNotMatch(
          line,
          /\$\{\{\s*(?:github\.event\.|github\.head_ref\b)/,
          `${name}:${i + 1} must not interpolate untrusted GitHub context directly inside run:`
        );
      }

      if (!inRunBlock) {
        const usesMatch = line.match(/^(\s*)(?:-\s*)?uses:\s*['"]?([^\s'"#]+)['"]?/);
        if (usesMatch) {
          const ref = usesMatch[2];
          assert.match(
            ref,
            /@[0-9a-f]{40}$/,
            `${name}:${i + 1} must pin action to a 40-char lowercase commit SHA: ${ref}`
          );
          if (ref.startsWith("actions/checkout@")) {
            const isListItem = /^\s*-\s+uses:/.test(line);
            const stepIndent = isListItem ? usesMatch[1].length : Math.max(0, usesMatch[1].length - 2);
            let found = false;
            for (let j = i + 1; j < lines.length; j++) {
              const nextTrim = lines[j].trim();
              if (!nextTrim || nextTrim.startsWith("#")) continue;
              if (indentOf(lines[j]) <= stepIndent) break;
              if (/^\s+persist-credentials:\s*false(?:\s*#.*)?$/.test(lines[j])) {
                found = true;
                break;
              }
            }
            assert.ok(found, `${name}:${i + 1} actions/checkout must set persist-credentials: false within its own step`);
          }
        }

        if (/^\s*(?:-\s*)?if:/.test(line)) {
          const ifCol = /^\s*-\s+if:/.test(line) ? ind + 2 : ind;
          let ifExpr = line;
          for (let j = i + 1; j < lines.length; j++) {
            const nextTrim = lines[j].trim();
            if (!nextTrim || nextTrim.startsWith("#")) continue;
            if (indentOf(lines[j]) <= ifCol) break;
            ifExpr += "\n" + lines[j];
          }
          assert.doesNotMatch(
            ifExpr,
            /\bsecrets\./,
            `${name}:${i + 1} must never reference secrets.* inside if:`
          );
        }
      }

      assert.doesNotMatch(
        line,
        /\b(?:python3(?:\b|$)|python\s+-|pip3?\s+install|actions\/setup-python|pytest\b|virtualenv\b)/i,
        `${name}:${i + 1} must not depend on Python tooling`
      );
    }
  }
});

test("ci.yml avoids tag trigger storms and preserves parallel cross-platform + native skill parity coverage", () => {
  const ci = read(".github/workflows/ci.yml");
  assert.doesNotMatch(extractOnHeader(ci), /^\s*tags:/m, "ci.yml must not trigger on release tags");

  const polyglot = extractJob(ci, "build-and-test");
  assert.match(polyglot, /name:\s*Linux Polyglot Suite \(Ubuntu\)/);
  assert.match(polyglot, /CARGO_PROFILE_DEV_DEBUG:\s*line-tables-only/);
  assert.match(polyglot, /components:\s*[^\n]*\brustfmt\b/);
  assert.match(polyglot, /cargo fmt --all -- --check/);
  assert.match(polyglot, /cargo clippy --locked --workspace --all-targets -- -D warnings/);
  assert.match(polyglot, /cargo test --locked --workspace --release/);
  assert.match(polyglot, /make -C vibeslayer-native-core all/);
  assert.match(polyglot, /vibeslayer-native-core\/bin\/test_c_sdk/);
  assert.match(
    polyglot,
    /VIBESLAYER_BIN="\$PWD\/vibeslayer-native-core\/bin\/vibe-slayer" node --test vibeslayer-suite\/test\/auto\.test\.js/,
    "build-and-test must exercise vibeslayer-suite native CLI delegation tests"
  );
  assert.match(polyglot, /-fsanitize=address,undefined/, "build-and-test must run ASan+UBSan on C99 SDK & FFI");
  assert.match(polyglot, /ASAN_OPTIONS=detect_leaks=1:halt_on_error=1/);
  assert.match(polyglot, /UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1/);
  assert.match(polyglot, /vibeslayer-native-core\/sdk_c\/test_c_sdk\.c/);
  assert.match(polyglot, /node skills\/vibe-slayer\/scripts\/self-test\.js/, "Native skill self-test must run inside build-and-test where vibe-slayer binary exists");

  const wasm = extractJob(ci, "wasm-and-features");
  assert.match(wasm, /name:\s*WASM & Feature-Split Suite \(Ubuntu\)/);
  assert.match(wasm, /cargo clippy --locked -p vs-server --no-default-features --all-targets -- -D warnings/);
  assert.match(wasm, /components:\s*[^\n]*\brustfmt\b/);
  assert.match(wasm, /cargo fmt --manifest-path crates\/vs-web-wasm\/Cargo\.toml -- --check/);
  assert.match(wasm, /wasm32-unknown-unknown/);

  const nodeJob = extractJob(ci, "node-and-skills");
  assert.match(nodeJob, /name:\s*Node\.js, TypeScript & Skill Suite \(Ubuntu\)/);
  assert.match(nodeJob, /node-version:\s*"20"/);
  assert.match(nodeJob, /node-version:\s*"22"/);
  assert.match(nodeJob, /bash scripts\/ci-typecheck\.sh/);
  assert.match(nodeJob, /node --test scripts\/ci-contracts\.test\.js/);

  const win = extractJob(ci, "windows-check");
  assert.match(win, /windows-2025/);
  assert.match(win, /CARGO_PROFILE_DEV_DEBUG:\s*line-tables-only/);
  assert.match(win, /cross-platform-binary\.test\.js/);

  const mac = extractJob(ci, "macos-check");
  assert.match(mac, /macos-15/);
  assert.match(mac, /CARGO_PROFILE_DEV_DEBUG:\s*line-tables-only/);
  assert.match(mac, /cargo test --locked --workspace/);
  assert.match(mac, /cross-platform-binary\.test\.js/);
});

test("release.yml enforces preflight, full-LTO shipped binaries, ordered dual-arch Trivy scans, and pre-promotion SLSA attestation", () => {
  const rel = read(".github/workflows/release.yml");
  assert.ok(extractJob(rel, "preflight").includes("Cargo.toml"));

  const oci = extractJob(rel, "publish-oci");
  assert.match(oci, /^\s+needs:\s*\[release\]/m, "publish-oci must depend strictly on release");
  assert.match(oci, /Attest SLSA build provenance for verified OCI index digest BEFORE promoting tags/);
  assert.doesNotMatch(oci, /--skip-db-update|TRIVY_SKIP_DB_UPDATE|offline-scan/i);

  const trivySteps = extractStepsUsing(oci, "aquasecurity/trivy-action@");
  assert.equal(trivySteps.length, 2, "publish-oci must run exactly two Trivy image scans (amd64 + arm64)");
  assert.match(trivySteps[0], /image-ref:\s*'vibe-slayer-scan:amd64'/);
  assert.match(trivySteps[1], /image-ref:\s*'vibe-slayer-scan:arm64'/);
  for (const step of trivySteps) {
    assert.match(step, /exit-code:\s*'1'/);
    assert.match(step, /severity:\s*'CRITICAL'/);
    assert.match(step, /cache-dir:\s*'\$\{\{\s*runner\.temp\s*\}\}\/trivy-cache'/);
  }
  assert.doesNotMatch(trivySteps[0], /skip-setup-trivy:\s*'true'|cache:\s*'false'/);
  assert.match(trivySteps[1], /cache:\s*'false'/);
  assert.match(trivySteps[1], /skip-setup-trivy:\s*'true'/);

  const pkgLinux = extractJob(rel, "package-linux");
  for (const img of ["debian:13-slim", "fedora:42", "alpine:3.21"]) {
    assert.ok(pkgLinux.includes(img), `package-linux must smoke-test ${img}`);
  }

  for (const jobId of ["build-musl", "build-linux-gnu", "build-desktop"]) {
    const section = extractJob(rel, jobId);
    assert.ok(section.includes("cargo build --locked --release"), `${jobId} must run cargo build --locked --release`);
    assert.doesNotMatch(
      section,
      /CARGO_PROFILE_RELEASE_(?:LTO|CODEGEN_UNITS)/,
      `${jobId} must build shipped binaries with full Cargo.toml LTO`
    );
  }
});

test("security.yml runs single-pass Trivy SARIF HIGH,CRITICAL gate, Gitleaks history scan, workspace + WASM cargo-deny, and zero-dep JS/Go assertions", () => {
  const sec = read(".github/workflows/security.yml");
  const trivy = extractJob(sec, "trivy-fs");
  assert.match(trivy, /scanners:\s*'vuln,secret,misconfig'/);
  assert.match(trivy, /ignore-unfixed:\s*true/);
  assert.match(trivy, /Enforce HIGH,CRITICAL gate from single-pass SARIF/);
  assert.match(trivy, /"HIGH",\s*"CRITICAL"/);
  assert.match(trivy, /res\?\.level === "error"/);
  assert.match(sec, /gitleaks_8\.30\.1_linux_x64\.tar\.gz/);
  assert.match(sec, /--full-history --all/);

  const supply = extractJob(sec, "rust-supply-chain");
  assert.match(supply, /manifest-path:\s*crates\/vs-web-wasm\/Cargo\.toml/);
  assert.match(supply, /Verify JS SDK packages maintain zero runtime dependencies/);
  assert.match(supply, /vibeslayer-suite\/package\.json/);
  assert.match(supply, /vibeslayer-policy-kit\/package\.json/);
  assert.match(supply, /"dependencies",\s*"optionalDependencies",\s*"peerDependencies"/);
  assert.match(supply, /"bundledDependencies",\s*"bundleDependencies"/);
  assert.doesNotMatch(supply, /npm\s+audit\s+--omit=dev|--package-lock-only/, "Zero-dep JS SDKs must use a manifest zero-dep assertion rather than temp-lockfile npm audit");
  assert.match(supply, /vibeslayer-native-core\/sdk_go\/go\.mod/);
});

test("Repository enforces single-provider GitHub Actions CI, crates/vs-cli layout, and modular web/auto decomposition", () => {
  assert.equal(
    fs.existsSync(path.join(ROOT, ".circleci", "config.yml")),
    false,
    ".circleci/config.yml must be absent (single-provider GitHub Actions CI)"
  );
  assert.equal(fs.existsSync(path.join(ROOT, ".circleci")), false, ".circleci directory must be removed");

  assert.equal(
    fs.existsSync(path.join(ROOT, "crates", "vs-cli", "Cargo.toml")),
    true,
    "crates/vs-cli/Cargo.toml must exist"
  );
  assert.equal(
    fs.existsSync(path.join(ROOT, "vibeslayer-native-core", "rust_core")),
    false,
    "Legacy vibeslayer-native-core/rust_core path must be absent"
  );

  const cliCargo = read("crates/vs-cli/Cargo.toml");
  assert.match(cliCargo, /^name = "vibeslayer-core"$/m, "crates/vs-cli/Cargo.toml must preserve package.name = vibeslayer-core");
  assert.match(cliCargo, /^name = "vibeslayer_core"$/m, "crates/vs-cli/Cargo.toml must preserve lib name vibeslayer_core");
  assert.match(cliCargo, /^name = "vibe-slayer"$/m, "crates/vs-cli/Cargo.toml must preserve bin name vibe-slayer");

  assert.equal(
    fs.existsSync(path.join(ROOT, "crates", "vs-server", "src", "web.rs")),
    false,
    "Monolithic crates/vs-server/src/web.rs must be replaced by crates/vs-server/src/web/"
  );
  for (const modFile of ["mod.rs", "handlers.rs", "loader.rs", "tests.rs"]) {
    assert.equal(
      fs.existsSync(path.join(ROOT, "crates", "vs-server", "src", "web", modFile)),
      true,
      `Missing modular web server file crates/vs-server/src/web/${modFile}`
    );
  }

  assert.equal(fs.existsSync(path.join(ROOT, "vibeslayer-suite", "src", "auto.js")), true, "vibeslayer-suite/src/auto.js facade must exist");
  for (const autoFile of ["vspk3.js", "registry.js", "scanner.js", "runtime.js", "verify.js", "protect.js", "demo.js"]) {
    assert.equal(
      fs.existsSync(path.join(ROOT, "vibeslayer-suite", "src", "auto", autoFile)),
      true,
      `Missing modular auto-protect file vibeslayer-suite/src/auto/${autoFile}`
    );
  }

  const mk = read("vibeslayer-native-core/Makefile");
  assert.ok(mk.includes("$(REPO_ROOT)/crates/*/src/*/*.rs"), "Makefile RUST_SRCS must track nested crates/*/src/*/*.rs sources");
  assert.doesNotMatch(mk, /\brust_core\b/, "Makefile must not reference legacy rust_core path");
});

test("Makefile builds CLI + vs-ffi in a single pass with portable Make syntax and C99 hardening", () => {
  const mk = read("vibeslayer-native-core/Makefile");
  assert.match(mk, /cargo build --locked --release[\s\S]*?-p vibeslayer-core -p vs-ffi/);
  assert.doesNotMatch(mk, /&:/, "Makefile must not use GNU Make 4.3-only grouped targets (&:)");
  for (const flag of ["-std=c99", "-fPIE", "-fstack-protector-strong", "-D_FORTIFY_SOURCE=2", "-Wl,-z,relro,-z,now", "-Werror"]) {
    assert.ok(mk.includes(flag), `Makefile missing C99 hardening flag: ${flag}`);
  }
});

test("scripts/ci-typecheck.sh passes bash -n and runs all 3 TypeScript suites in parallel with EXIT cleanup", () => {
  const scriptPath = path.join(ROOT, "scripts", "ci-typecheck.sh");
  const text = read("scripts/ci-typecheck.sh");
  execFileSync("bash", ["-n", scriptPath], { stdio: "pipe" });
  assert.match(text, /--prefer-offline/);
  assert.match(text, /trap cleanup EXIT/);
  assert.match(text, /PID_SUITE_NODE=/);
  assert.match(text, /PID_SUITE_DOM=/);
  assert.match(text, /PID_POLICY=/);
  assert.match(text, /wait "\$pid"/);
});

test("Workspace manifests, Dockerfiles, flake.nix, JS SDKs, and CHANGELOG stay in 100% SemVer lockstep", () => {
  const rootCargo = read("Cargo.toml");
  const verMatch = rootCargo.match(/^version = "([0-9]+\.[0-9]+\.[0-9]+)"/m);
  assert.ok(verMatch, "Root Cargo.toml must declare strict MAJOR.MINOR.PATCH version");
  const ver = verMatch[1];

  const wasmCargo = read("crates/vs-web-wasm/Cargo.toml");
  assert.ok(wasmCargo.includes(`version = "${ver}"`), "crates/vs-web-wasm/Cargo.toml version drift");

  const suitePkg = JSON.parse(read("vibeslayer-suite/package.json"));
  const policyPkg = JSON.parse(read("vibeslayer-policy-kit/package.json"));
  assert.equal(suitePkg.version, ver, "vibeslayer-suite/package.json version drift");
  assert.equal(policyPkg.version, ver, "vibeslayer-policy-kit/package.json version drift");

  assert.ok(read("Dockerfile").includes(`ARG VERSION="${ver}"`), "Dockerfile version drift");
  assert.ok(read("packaging/Dockerfile.oci").includes(`ARG VERSION="${ver}"`), "packaging/Dockerfile.oci version drift");
  assert.ok(read("flake.nix").includes(`version = "${ver}";`), "flake.nix version drift");
  assert.ok(read("docker-compose.yml").includes(`VIBESLAYER_VERSION:-v${ver}`), "docker-compose.yml version drift");
  assert.ok(read("vibeslayer-policy-kit/src/index.js").includes(`VERSION: "${ver}"`), "vibeslayer-policy-kit/src/index.js version drift");
  assert.ok(read("vibeslayer-suite/src/core/authority.js").includes(`VERSION: "${ver}"`), "vibeslayer-suite/src/core/authority.js version drift");
  assert.ok(read("SECURITY.md").includes(`v${ver}`), "SECURITY.md version drift");
  assert.ok(read("CHANGELOG.md").includes(`## [${ver}] - `), "CHANGELOG.md missing version section");
});

test("Agent Skill conforms to agentskills.io specification and README exposes one-command install", () => {
  const md = read("skills/vibe-slayer/SKILL.md").replace(/\r\n/g, "\n");
  const fm = md.match(/^---\n([\s\S]*?)\n---\n/);
  assert.ok(fm, "skills/vibe-slayer/SKILL.md must have YAML frontmatter");
  const header = fm[1];
  assert.match(header, /^name:\s*vibe-slayer$/m);
  assert.match(header, /^license:\s*Apache-2\.0$/m);
  const descMatch = header.match(/^description:\s*>-?\n((?:  .+\n?)+)/m);
  assert.ok(descMatch, "SKILL.md must declare a non-empty description");
  const descText = descMatch[1].replace(/^  /gm, "").trim();
  assert.ok(descText.length >= 40 && descText.length <= 1024, `description length ${descText.length} out of bounds`);
  const compatMatch = header.match(/^compatibility:\s*(.+)$/m);
  const compatText = compatMatch ? compatMatch[1].trim() : "";
  assert.ok(compatText.length > 0 && compatText.length <= 500, "compatibility must be 1..500 chars");

  const bashCmds = [...md.matchAll(/```bash\n([\s\S]*?)```/g)]
    .map((m) => m[1])
    .join("\n")
    .split("\n")
    .filter((l) => !l.trim().startsWith("#"))
    .join("\n");
  assert.doesNotMatch(bashCmds, /(?:^|\s)--(?:key|secret|token)(?=$|\s|=)/, "SKILL.md must never pass raw secrets via argv flags");
  assert.doesNotMatch(bashCmds, /\bALLOW_PLAYWRIGHT\b/, "SKILL.md must never enable ALLOW_PLAYWRIGHT in commands");

  const lic = read("skills/vibe-slayer/LICENSE");
  assert.ok(lic.includes("Apache License") && lic.includes("Version 2.0"));

  const readme = read("README.md");
  assert.match(readme, /^## AI Agent Skill$/m);
  assert.ok(readme.includes("npx skills add HusX99/vibe-slayer"));
  assert.ok(readme.includes("https://skills.sh/husx99/vibe-slayer/vibe-slayer"));
  assert.ok(readme.includes("(skills/vibe-slayer/SKILL.md)"));
});
