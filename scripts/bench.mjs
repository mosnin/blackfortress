#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// Compares BlackFortress with osv-scanner (dependencies) and gitleaks
// (secrets) on the same directories. Tools that are not on PATH are left out
// and named as left out. Prints counts and every disagreement. A secret is
// only ever named by rule, file and line: gitleaks runs with full redaction
// and its value fields are never read.
//
// Usage: npm run bench -- [--json] DIR...      (method: docs/BENCHMARK.md)

import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, join, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

const USAGE = "usage: npm run bench -- [--json] DIR...";
const args = process.argv.slice(2);
const json = args.includes("--json");
const dirs = args.filter((a) => a !== "--json");
if (dirs.length === 0 || dirs.some((d) => d.startsWith("-"))) {
  console.error(USAGE);
  process.exit(2);
}
for (const d of dirs) {
  if (!statSync(d, { throwIfNoEntry: false })?.isDirectory()) {
    console.error(`bench: ${d} is not a directory\n${USAGE}`);
    process.exit(2);
  }
}

const dist = join(dirname(fileURLToPath(import.meta.url)), "..", "dist");
const load = (...p) =>
  import(join(dist, ...p)).catch((e) => {
    console.error(`bench: ${e.message}\nRun npm run build first.`);
    process.exit(2);
  });
const { runScan, discoverFiles, DEFAULT_POLICY, VERSION } = await load("index.js");
const { which } = await load("external", "which.js");
const { normalizePyPIName, lockfileKind } = await load("sca", "index.js");
const { affectedVersions } = await load("model.js");

const MAX_BUFFER = 512 * 1024 * 1024;
const TIMEOUT_MS = 10 * 60_000;
const scratch = realpathSync(mkdtempSync(join(tmpdir(), "bf-bench-")));
process.on("exit", () => rmSync(scratch, { recursive: true, force: true }));
const emptyDir = join(scratch, "empty");
mkdirSync(emptyDir);
const emptyConfig = join(scratch, "osv-scanner.toml");
writeFileSync(emptyConfig, "");
// The tools' own default rules, whatever configuration the scanned tree carries.
const gitleaksEnv = { ...process.env, GITLEAKS_CONFIG_TOML: "[extend]\nuseDefault = true\n" };
delete gitleaksEnv.GITLEAKS_CONFIG;

const tools = { osv: which("osv-scanner"), gitleaks: which("gitleaks") };
const versionOf = (bin, args) => (bin ? /\d+\.\d+\.\d+/.exec(spawnSync(bin, args, { encoding: "utf8" }).stdout ?? "")?.[0] ?? "unknown" : null);
const versions = { blackfortress: VERSION, "osv-scanner": versionOf(tools.osv, ["--version"]), gitleaks: versionOf(tools.gitleaks, ["version"]) };

const posix = (root, p) => relative(root, resolve(root, p)).split(sep).join("/");
const nameKey = (eco, name) => `${eco}/${eco === "PyPI" ? normalizePyPIName(name) : name}`;
const versionKey = (eco, v) => (eco === "Go" || eco === "Packagist" ? v.replace(/^v/i, "") : v);
const isAdvisoryId = (r) => /^[A-Za-z][A-Za-z0-9]*-[A-Za-z0-9._:-]+$/.test(r) && !/^CWE-/i.test(r);

/** One row per vulnerable (manifest, package, version, advisory). */
function osvRows(root) {
  const t0 = Date.now();
  const p = spawnSync(tools.osv, ["scan", "source", "--recursive", "--no-resolve", "--config", emptyConfig, "--format", "json", root], { encoding: "utf8", maxBuffer: MAX_BUFFER, timeout: TIMEOUT_MS, cwd: emptyDir });
  // 0: clean, 1: vulnerabilities found, 128: no package sources found.
  if (p.status === 128) return { rows: [], ms: Date.now() - t0 };
  if (p.status !== 0 && p.status !== 1) throw new Error(`osv-scanner exited with ${p.status ?? p.signal ?? p.error?.code} (${(p.stderr ?? "").trim().split("\n").pop().slice(0, 160)})`);
  const rows = [];
  for (const res of JSON.parse(p.stdout).results ?? []) {
    const manifest = posix(root, res.source.path);
    for (const k of res.packages ?? []) {
      if (!k.package?.version) continue;
      const eco = String(k.package.ecosystem).split(":")[0];
      for (const g of k.groups ?? []) rows.push({ manifest, pkg: nameKey(eco, k.package.name), version: versionKey(eco, k.package.version), ids: [...new Set([...g.ids, ...(g.aliases ?? [])])] });
    }
  }
  return { rows, ms: Date.now() - t0 };
}

function bfDependencyRows(result) {
  const rows = [];
  for (const f of result.findings) {
    if (f.kind !== "dependency" || !f.package) continue;
    const ids = [...new Set([f.ruleId, ...(f.references ?? []).filter(isAdvisoryId)])];
    for (const v of affectedVersions(f.package)) rows.push({ manifest: f.package.manifest, pkg: nameKey(f.package.ecosystem, f.package.name), version: versionKey(f.package.ecosystem, v.version), ids });
  }
  return rows;
}

let failed = false;
const same = (a, b) => a.manifest === b.manifest && a.pkg === b.pkg && a.version === b.version && a.ids.some((i) => b.ids.includes(i));
const without = (list, other) => list.filter((a) => !other.some((b) => same(a, b)));

function gitleaksRows(root) {
  const t0 = Date.now();
  const report = join(scratch, "gitleaks.json");
  writeFileSync(report, "[]");
  const p = spawnSync(tools.gitleaks, ["dir", root, "--redact=100", "--no-banner", "--no-color", "--log-level", "error", "--exit-code", "0", "--ignore-gitleaks-allow", "--gitleaks-ignore-path", emptyDir, "--report-format", "json", "--report-path", report], { maxBuffer: MAX_BUFFER, timeout: TIMEOUT_MS, cwd: emptyDir, env: gitleaksEnv, stdio: "ignore" });
  if (p.status !== 0) throw new Error(`gitleaks exited with ${p.status ?? p.signal ?? p.error?.code}`);
  const rows = JSON.parse(readFileSync(report, "utf8")).map((h) => ({ path: posix(root, h.File), start: h.StartLine, end: h.EndLine ?? h.StartLine, rule: h.RuleID }));
  rmSync(report, { force: true });
  return { rows, ms: Date.now() - t0 };
}

function bfSecretRows(result) {
  const rows = [];
  for (const f of result.findings) {
    if (f.kind !== "secret") continue;
    for (const l of [f.location, ...(f.otherLocations ?? [])]) if (l) rows.push({ path: l.path, start: l.startLine ?? 1, end: l.endLine ?? l.startLine ?? 1, rule: f.ruleId, severity: f.severity });
  }
  return rows;
}
const overlaps = (a, b) => a.path === b.path && a.start <= b.end && b.start <= a.end;

async function benchOne(dir) {
  const root = realpathSync(dir);
  const out = { name: basename(root) };
  const t0 = Date.now();
  // An empty directory as cache: a warm cache would flatter the timing.
  const bf = await runScan(root, { scanners: ["sca", "secrets"], cacheDir: mkdtempSync(join(scratch, "cache-")), useExternal: false });
  out.blackfortressMs = Date.now() - t0;
  const sca = bf.coverage.find((c) => c.scanner === "sca");
  out.coverage = { sca: sca?.status ?? "missing", secrets: bf.coverage.find((c) => c.scanner === "secrets")?.status ?? "missing" };

  // One tool failing on a directory does not take the other comparison with it.
  const attempt = (tool, fn) => {
    try {
      return fn(root);
    } catch (e) {
      failed = true;
      out[tool] = { error: e.message };
      return null;
    }
  };
  const osv = tools.osv && attempt("dependencies", osvRows);
  if (osv) {
    const ours = bfDependencyRows(bf);
    const { rows: theirs, ms } = osv;
    const unread = theirs.filter((r) => lockfileKind(r.manifest) === null);
    const comparable = theirs.filter((r) => !unread.includes(r));
    out.dependencies = { osvScanner: theirs.length, blackfortress: ours.length, missed: without(comparable, ours), extra: without(ours, theirs), unsupportedManifests: unread, osvScannerMs: ms };
  }
  const leaks = tools.gitleaks && attempt("secrets", gitleaksRows);
  if (leaks) {
    const ours = bfSecretRows(bf);
    const { rows: theirs, ms } = leaks;
    const scanned = new Set(discoverFiles(root, DEFAULT_POLICY).map((f) => f.path));
    const outside = theirs.filter((r) => !scanned.has(r.path));
    const inside = theirs.filter((r) => scanned.has(r.path));
    out.secrets = { gitleaks: inside.length, blackfortress: ours.length, both: inside.filter((a) => ours.some((b) => overlaps(a, b))).length, onlyGitleaks: inside.filter((a) => !ours.some((b) => overlaps(a, b))), onlyBlackfortress: ours.filter((a) => !inside.some((b) => overlaps(a, b))), outsideScope: outside.length, gitleaksMs: ms };
  }
  return out;
}

/** Rows that differ only in what `item` returns share a line. */
function list(title, rows, head, item) {
  const groups = new Map();
  for (const r of rows) groups.set(head(r), [...(groups.get(head(r)) ?? []), item(r)]);
  return rows.length > 0 ? [`${title} (${rows.length}):`, ...[...groups].map(([h, items]) => `  ${h}  ${items.join(", ")}`), ""] : [];
}
const deps = (title, rows) => list(title, rows, (r) => `${r.manifest}  ${r.pkg}@${r.version} `, (r) => r.ids.find((i) => i.startsWith("GHSA-")) ?? r.ids[0]);
const secrets = (title, rows) => list(title, rows, (r) => `${r.path}  ${r.rule}${r.severity ? ` (${r.severity})` : ""}  line`, (r) => r.start);
// File and package names come from the scanned tree: no control characters on the terminal.
const clean = (s) => s.replace(/[\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/g, "?");
const print = (lines) => console.log(lines.map(clean).join("\n"));

const results = [];
for (const d of dirs) {
  try {
    results.push(await benchOne(d));
  } catch (e) {
    failed = true;
    console.error(`bench: ${clean(d)}: ${clean(e.message)}`);
  }
}

if (json) console.log(JSON.stringify({ versions, results }, null, 2));
else {
  print([Object.entries(versions).map(([k, v]) => `${k} ${v ?? "not on PATH, not compared"}`).join(" | "), ""]);
  const row = (r, side, cells) => `| ${r.name} | ${side.error ? `not compared: ${side.error.replaceAll("|", "/")}` : cells().join(" | ")} |`;
  if (tools.osv) {
    print(["## Dependencies: vulnerable (manifest, package, version, advisory)", "", "| Directory | osv-scanner | BlackFortress | Missed | Extra | In manifests BlackFortress does not read | BlackFortress coverage |", "|---|---|---|---|---|---|---|"]);
    print([...results.map((r) => row(r, r.dependencies, () => [r.dependencies.osvScanner, r.dependencies.blackfortress, r.dependencies.missed.length, r.dependencies.extra.length, r.dependencies.unsupportedManifests.length, r.coverage.sca])), ""]);
    for (const { name, dependencies: d } of results) if (!d.error) for (const l of [deps(`${name}: missed by BlackFortress`, d.missed), deps(`${name}: reported by BlackFortress only`, d.extra), deps(`${name}: in manifests BlackFortress does not read`, d.unsupportedManifests)]) if (l.length > 0) print(l);
  }
  if (tools.gitleaks) {
    print(["## Secrets: matches by file and line", "", "| Directory | gitleaks | BlackFortress | gitleaks matches also found | gitleaks only | BlackFortress only | gitleaks, in files BlackFortress skips |", "|---|---|---|---|---|---|---|"]);
    print([...results.map((r) => row(r, r.secrets, () => [r.secrets.gitleaks, r.secrets.blackfortress, r.secrets.both, r.secrets.onlyGitleaks.length, r.secrets.onlyBlackfortress.length, r.secrets.outsideScope])), "", "A match is not a leak: both columns need a person to judge them.", ""]);
    for (const { name, secrets: x } of results) if (!x.error) for (const l of [secrets(`${name}: gitleaks only`, x.onlyGitleaks), secrets(`${name}: BlackFortress only`, x.onlyBlackfortress)]) if (l.length > 0) print(l);
  }
}
process.exitCode = failed ? 1 : 0;
