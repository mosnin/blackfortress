// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { computeResultSha256 } from "../src/baseline.js";
import { selectGroups } from "../src/fix/select.js";
import { planFixes } from "../src/harness/plan.js";
import { saveLastScan } from "../src/mcp/lastscan.js";
import { TOOLS } from "../src/mcp/tools.js";
import type { ExploitedCatalog, Finding, ScanResult, Severity } from "../src/model.js";
import { sortFindings } from "../src/priority.js";
import { toCycloneDx, toMarkdown, toSarif } from "../src/report/index.js";
import { createScaScanner } from "../src/sca/index.js";
import type { KevOptions } from "../src/sca/kev.js";
import { runScan } from "../src/scan.js";
import { validateSarif } from "./report/sarif-validate.js";
import { FIXTURES } from "./sca/helpers.js";

const KEV = readFileSync(join(FIXTURES, "kev-sample.json"), "utf8");
const NOW = new Date("2026-12-22T00:00:00Z");
const LISTED = "CVE-2026-140097";

function finding(id: string, severity: Severity, over: Partial<Finding> = {}): Finding {
  return { fingerprint: `bf1:${id}`, kind: "dependency", ruleId: id, title: id, description: "", severity, confidence: 1, source: "bf-sca", package: { ecosystem: "npm", name: id.toLowerCase(), version: "1.0.0", manifest: "package-lock.json" }, ...over };
}
const exploited: NonNullable<Finding["exploited"]> = { source: "cisa-kev", cves: [LISTED], dateAdded: "2026-12-11", ransomware: false };
const scope = (s: "runtime" | "dev" | "unknown"): Partial<Finding> => ({ exposure: { scope: s, basis: "lockfile" } });

test("malware, then exploited, then severity, then runtime before dev", () => {
  const want = [
    finding("MAL-1", "critical", scope("dev")),
    finding("KEV-HIGH", "high", { exploited }),
    finding("KEV-LOW-DEV", "low", { exploited, ...scope("dev") }),
    finding("CRIT", "critical", scope("runtime")),
    finding("CRIT-DEV", "critical", scope("dev")),
    finding("HIGH-A", "high", scope("unknown")),
    finding("HIGH-B", "high", scope("runtime")),
    finding("HIGH-C", "high"),
    finding("HIGH-0-DEV", "high", scope("dev")),
  ];
  const input = [...want].reverse();
  const before = JSON.stringify(input);
  assert.deepEqual(sortFindings(input).map((f) => f.ruleId), want.map((f) => f.ruleId));
  assert.equal(JSON.stringify(input), before);
});

interface Pkg {
  name: string;
  dev?: boolean;
  id: string;
  cve?: string;
  severity: string;
}

const PKGS: Pkg[] = [
  { name: "devkev", dev: true, id: "GHSA-1111-1111-1111", cve: LISTED, severity: "MODERATE" },
  { name: "runcrit", id: "GHSA-2222-2222-2222", cve: "CVE-2020-0001", severity: "CRITICAL" },
  { name: "adevhigh", dev: true, id: "GHSA-3333-3333-3333", severity: "HIGH" },
  { name: "runhigh", id: "GHSA-4444-4444-4444", severity: "HIGH" },
];

/** A scan of a small npm project with a stand-in advisory service and the given feed. */
async function scan(pkgs: Pkg[], kev: KevOptions, offline = false, failOn: Severity = "high"): Promise<{ result: ScanResult; root: string }> {
  const root = mkdtempSync(join(tmpdir(), "bf-priority-"));
  const section = (dev: boolean): Record<string, string> => Object.fromEntries(pkgs.filter((p) => (p.dev === true) === dev).map((p) => [p.name, "^1.0.0"]));
  const manifest = { name: "x", version: "1.0.0", license: "MIT", dependencies: section(false), devDependencies: section(true) };
  mkdirSync(join(root, "app"));
  const entries = pkgs.map((p) => [`node_modules/${p.name}`, { version: "1.0.0", license: "MIT", ...(p.dev ? { dev: true } : {}) }]);
  writeFileSync(join(root, "app", "package.json"), JSON.stringify(manifest));
  writeFileSync(join(root, "app", "package-lock.json"), JSON.stringify({ name: "x", version: "1.0.0", lockfileVersion: 3, requires: true, packages: { "": manifest, ...Object.fromEntries(entries) } }));
  const sca = createScaScanner({
    offline: false,
    cacheDir: undefined,
    fetch: async (url, init) => {
      const reply = (x: unknown): { status: number; headers: { get(): null }; text(): Promise<string> } => ({ status: 200, headers: { get: () => null }, text: async () => JSON.stringify(x) });
      if (url.endsWith("/v1/querybatch")) {
        const q = (JSON.parse(init.body!) as { queries: { package: { name: string } }[] }).queries;
        return reply({ results: q.map((x) => ({ vulns: pkgs.filter((p) => p.name === x.package.name).map((p) => ({ id: p.id })) })) });
      }
      const p = pkgs.find((x) => url.endsWith(x.id))!;
      return reply({ id: p.id, summary: `problem in ${p.name}`, aliases: p.cve ? [p.cve] : [], database_specific: { severity: p.severity }, affected: [{ package: { ecosystem: "npm", name: p.name }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "1.0.1" }] }] }] });
    },
  });
  try {
    const result = await runScan(root, { offline, failOn, cacheDir: `${root}-cache` }, { now: () => NOW, scanners: [sca], kev });
    return { result, root };
  } finally {
    rmSync(root, { recursive: true, force: true });
    rmSync(`${root}-cache`, { recursive: true, force: true });
  }
}

const good = (): KevOptions => ({ source: { url: "https://good.test/kev" }, fetch: async () => ({ status: 200, text: async () => KEV }) });
let n = 0;
const bad = (text: string): KevOptions => ({ source: { url: `https://bad${n++}.test/kev` }, fetch: async () => ({ status: 200, text: async () => text }) });
const names = (fs: readonly Finding[]): string[] => fs.map((f) => f.package!.name);

/** What the MCP list_findings tool answers about a saved scan. */
async function listFindingsOrder(result: ScanResult): Promise<{ names: string[]; status: string }> {
  const root = mkdtempSync(join(tmpdir(), "bf-priority-mcp-"));
  try {
    saveLastScan(root, result);
    const tool = TOOLS.find((t) => t.name === "list_findings")!;
    const out = (await tool.handler({}, { roots: [root], scan: async () => result, now: () => NOW, log: () => undefined })).structuredContent!;
    return {
      names: (out["findings"] as { package: { name: string } }[]).map((f) => f.package.name),
      status: (out["prioritization"] as { exploited: ExploitedCatalog }).exploited.status,
    };
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

/** The scan without the root, which is a new temp directory each time, and without the signals. */
function bare(r: ScanResult): unknown {
  const { prioritization: _p, root: _r, ...inputs } = r.inputs;
  return { verdict: r.verdict, summary: r.summary, coverage: r.coverage.map(({ durationMs: _d, ...c }) => c), packages: r.packages, inputs, findings: r.findings.map(({ exploited: _e, exposure: _x, ...f }) => f) };
}

test("the signals change nothing but themselves: same findings, order in the file, summary and verdict", async () => {
  const signals = (await scan(PKGS, good())).result;
  const without = (await scan(PKGS, { source: { url: null, reason: "off" } })).result;
  assert.deepEqual(bare(signals), bare(without));
  assert.equal(signals.verdict, "fail");
  assert.deepEqual(names(signals.findings), ["runcrit", "adevhigh", "runhigh", "devkev"], "the file keeps its order");
  assert.equal(signals.inputs.prioritization!.exploited.status, "current");
  assert.equal(without.inputs.prioritization!.exploited.status, "unavailable");
  assert.equal(signals.findings.filter((f) => f.exploited).length, 1);
  assert.equal(signals.resultSha256, computeResultSha256(signals));
  // A listed finding below the threshold does not fail the scan either.
  assert.equal((await scan([PKGS[0]!], good())).result.verdict, "pass");
});

test("a dev-only listed finding comes before an unlisted runtime critical, in every list", async () => {
  const { result, root } = await scan(PKGS, good());
  const want = ["devkev", "runcrit", "runhigh", "adevhigh"];
  assert.deepEqual(names(sortFindings(result.findings)), want);
  assert.deepEqual(names(result.findings.filter((f) => f.exposure?.scope === "dev")).sort(), ["adevhigh", "devkev"]);
  assert.deepEqual(planFixes(result, root).map((p) => p.package!.name), want);
  assert.match(planFixes(result, root)[0]!.notes.at(-1)!, /Known to be exploited.*CVE-2026-140097/);
  assert.deepEqual(selectGroups(result, { severity: "low" }).map((g) => g.package), want);
  const sarif = toSarif(result);
  assert.deepEqual(validateSarif(sarif), []);
  assert.deepEqual(sarif.runs[0]!.results.map((r) => (r.properties["package"] as { name: string }).name), want);
  const md = toMarkdown(result);
  assert.deepEqual([...md.matchAll(/^- \*\*\w+\*\* `[^`]+` (\w+)/gm)].map((m) => m[1]), want);
  assert.match(md, /Known exploited: CVE-2026-140097 /);
  assert.match(md, /checked against CISA KEV 2026\.12\.18/);
  assert.match(JSON.stringify(toCycloneDx(result)), /"blackfortress:exploited","value":"cisa-kev: CVE-2026-140097"/);
  assert.deepEqual(await listFindingsOrder(result), { names: want, status: "current" });
});

test("a failed, malformed, stale or skipped feed is stated and leaves the verdict alone", async () => {
  const want = (await scan(PKGS, good())).result;
  const cases: [string, KevOptions, boolean, ExploitedCatalog["status"]][] = [
    ["malformed", bad("[]"), false, "unavailable"],
    ["failed", { source: { url: "https://dead.test/kev" }, backoffMs: 1, fetch: async () => Promise.reject(new Error("down")) }, false, "unavailable"],
    ["offline", good(), true, "unavailable"],
    ["stale", bad(KEV.replace(/"dateReleased": "2026-12/, '"dateReleased": "2026-10')), false, "stale"],
  ];
  for (const [name, kev, offline, status] of cases) {
    const { result } = await scan(PKGS, kev, offline);
    const c = result.inputs.prioritization!.exploited;
    assert.equal(c.status, status, name);
    assert.ok(c.detail, name);
    assert.equal(result.verdict, want.verdict, name);
    assert.deepEqual(result.summary, want.summary, name);
    assert.match(toMarkdown(result), status === "stale" ? /not current/ : /was not checked.*may still be exploited/, name);
    const sarif = toSarif(result);
    assert.ok(sarif.runs[0]!.invocations[0]!.toolExecutionNotifications.some((x) => x.level === "note" && /exploitation/.test(x.message.text)), name);
    assert.equal(sarif.runs[0]!.invocations[0]!.executionSuccessful, true);
    assert.equal((await listFindingsOrder(result)).status, status, name);
  }
});

test("moving a package to devDependencies does not turn fail into pass", async () => {
  const runtime = (await scan([PKGS[3]!], good())).result;
  const dev = (await scan([{ ...PKGS[3]!, dev: true }], good())).result;
  assert.equal(runtime.findings[0]!.exposure!.scope, "runtime");
  assert.equal(dev.findings[0]!.exposure!.scope, "dev");
  assert.equal(runtime.verdict, "fail");
  assert.equal(dev.verdict, "fail");
  assert.equal(dev.findings[0]!.fingerprint, runtime.findings[0]!.fingerprint);
  assert.deepEqual(dev.summary, runtime.summary);
});
