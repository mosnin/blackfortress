// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// Adapter for osv-scanner (https://google.github.io/osv-scanner/). Parses the
// documented JSON output: results[].source, results[].packages[].package,
// .vulnerabilities (OSV records) and .groups (aliases with max_severity).
// It emits one finding per installed version; findings for several versions of
// one package share a fingerprint and the orchestrator merges them.

import type { Ecosystem, Finding, FixSuggestion, PackageRef, Scanner, ScannerOutput, Severity } from "../model.js";
import { fingerprint } from "../fingerprint.js";
import { applyMaliciousRemedy, isMaliciousAdvisory } from "../sca/malicious.js";
import { parseVersion, probeTool, runTool, stderrTail } from "./exec.js";
import { arr, compareVersions, isRecord, normalizeCwes, num, relPath, severityFromScore, severityFromWord, str, toEcosystem } from "./util.js";

export const OSV_SCANNER_SOURCE = "osv-scanner";

export interface OsvParseResult {
  /** False when the output could not be read at all. */
  ok: boolean;
  findings: Finding[];
  errors: string[];
}

interface Group {
  ids: string[];
  aliases: string[];
  maxSeverity?: number;
}

/** Aliases a record names. */
function refsOf(vuln: Record<string, unknown>): string[] {
  return arr(vuln.aliases).filter((x): x is string => typeof x === "string");
}

function primaryId(ids: string[]): string {
  return ids.find((i) => i.startsWith("GHSA-")) ?? ids[0] ?? "UNKNOWN";
}

function cvssOf(vuln: Record<string, unknown>, score: number | undefined): Finding["cvss"] | undefined {
  const entries = arr(vuln.severity).filter(isRecord);
  const pick = (type: string) => entries.find((e) => str(e.type) === type);
  const e = pick("CVSS_V3") ?? pick("CVSS_V4") ?? pick("CVSS_V2");
  const vector = e ? str(e.score) : undefined;
  if (!vector) return undefined;
  const m = /^CVSS:(\d\.\d)\//.exec(vector);
  const version = m?.[1] ?? (str(e?.type) === "CVSS_V2" ? "2.0" : "unknown");
  if (score === undefined) return undefined;
  return { version, vector, score };
}

/** Smallest "fixed" version above the installed one, from the OSV affected ranges for this package. */
export function fixedVersionFor(vuln: Record<string, unknown>, name: string, ecosystem: string, installed: string): string | undefined {
  const candidates: string[] = [];
  for (const a of arr(vuln.affected).filter(isRecord)) {
    const pkg = isRecord(a.package) ? a.package : {};
    if ((str(pkg.name) ?? "").toLowerCase() !== name.toLowerCase()) continue;
    if (str(pkg.ecosystem) && (str(pkg.ecosystem) ?? "").split(":")[0] !== ecosystem.split(":")[0]) continue;
    for (const r of arr(a.ranges).filter(isRecord)) {
      if (str(r.type) === "GIT") continue;
      for (const ev of arr(r.events).filter(isRecord)) {
        const fixed = str(ev.fixed);
        if (fixed && compareVersions(fixed, installed) > 0) candidates.push(fixed);
      }
    }
  }
  candidates.sort(compareVersions);
  return candidates[0];
}

function upgradeCommands(eco: Ecosystem, name: string, version: string): string[] | undefined {
  switch (eco) {
    case "npm":
      return [`npm install ${name}@${version}`];
    case "PyPI":
      return [`pip install "${name}>=${version}"`];
    case "Go":
      return [`go get ${name}@${version.startsWith("v") ? version : "v" + version}`, "go mod tidy"];
    case "crates.io":
      return [`cargo update -p ${name} --precise ${version}`];
    case "RubyGems":
      return [`bundle update ${name}`];
    case "Packagist":
      return [`composer update ${name}`];
    default:
      return undefined;
  }
}

function parseGroups(p: Record<string, unknown>): Group[] {
  return arr(p.groups)
    .filter(isRecord)
    .map((g) => ({
      ids: arr(g.ids).filter((x): x is string => typeof x === "string"),
      aliases: arr(g.aliases).filter((x): x is string => typeof x === "string"),
      maxSeverity: num(g.max_severity),
    }))
    .filter((g) => g.ids.length > 0);
}

/**
 * Parses osv-scanner JSON output. `root` is the scan root, used to turn the
 * absolute source paths osv-scanner reports into relative manifest paths.
 */
export function parseOsvScannerJson(text: string, root: string): OsvParseResult {
  const errors: string[] = [];
  let doc: unknown;
  try {
    doc = JSON.parse(text);
  } catch (e) {
    return { ok: false, findings: [], errors: [`osv-scanner output is not valid JSON: ${(e as Error).message}`] };
  }
  if (!isRecord(doc)) return { ok: false, findings: [], errors: ["osv-scanner output is not a JSON object"] };
  const findings: Finding[] = [];
  for (const result of arr(doc.results).filter(isRecord)) {
    const source = isRecord(result.source) ? result.source : {};
    const manifest = relPath(str(source.path) ?? "", root);
    for (const p of arr(result.packages).filter(isRecord)) {
      const pkgInfo = isRecord(p.package) ? p.package : {};
      const name = str(pkgInfo.name) ?? "";
      const version = str(pkgInfo.version) ?? "";
      const ecoRaw = str(pkgInfo.ecosystem) ?? "";
      const eco = toEcosystem(ecoRaw);
      if (!name) {
        errors.push("osv-scanner reported a package without a name");
        continue;
      }
      const vulns = arr(p.vulnerabilities).filter(isRecord);
      const byId = new Map<string, Record<string, unknown>>();
      for (const v of vulns) {
        const id = str(v.id);
        if (id) byId.set(id, v);
      }
      let groups = parseGroups(p);
      if (groups.length === 0) groups = [...byId.keys()].map((id) => ({ ids: [id], aliases: arr(byId.get(id)?.aliases).filter((x): x is string => typeof x === "string") }));

      const perGroup = groups.map((g) => {
        const id = primaryId(g.ids);
        const vuln = byId.get(id) ?? g.ids.map((i) => byId.get(i)).find(Boolean) ?? {};
        const fixed = version ? fixedVersionFor(vuln, name, ecoRaw, version) : undefined;
        return { g, id, vuln, fixed };
      });
      const fixes = perGroup.map((x) => x.fixed).filter((x): x is string => !!x).sort(compareVersions);
      const target = fixes[fixes.length - 1];

      for (const { g, id, vuln, fixed } of perGroup) {
        const dbs = isRecord(vuln.database_specific) ? vuln.database_specific : {};
        const score = g.maxSeverity;
        const severity: Severity = isMaliciousAdvisory([...g.ids, ...g.aliases, ...refsOf(vuln)]) ? "critical" : score !== undefined ? severityFromScore(score) : (severityFromWord(str(dbs.severity)) ?? "medium");
        const cwe = normalizeCwes(dbs.cwe_ids);
        const refs = new Set<string>([...g.ids, ...g.aliases, ...refsOf(vuln)]);
        refs.delete(id);
        const summary = str(vuln.summary)?.trim();
        const details = str(vuln.details)?.trim();
        const pkgRef: PackageRef | undefined = eco ? { ecosystem: eco, name, version, manifest, affected: [fixed ? { version, targetVersion: target ?? fixed } : { version }] } : undefined;
        const f: Finding = {
          fingerprint: fingerprint({ kind: "dependency", ruleId: id, path: manifest, packageKey: `${eco ?? ecoRaw}/${name}` }),
          kind: "dependency",
          ruleId: id,
          title: summary ? `${name}@${version}: ${summary}` : `${name}@${version} is affected by ${id}`,
          description: details || summary || `${name}@${version} (${ecoRaw}) is affected by ${id}.`,
          severity,
          confidence: 0.9,
          source: OSV_SCANNER_SOURCE,
        };
        if (pkgRef) f.package = pkgRef;
        else f.location = { path: manifest || "." };
        const refList = [...refs, ...cwe].sort();
        if (refList.length) f.references = refList;
        if (cwe.length) f.cwe = cwe;
        const cvss = cvssOf(vuln, score);
        if (cvss) f.cvss = cvss;
        if (fixed) {
          const tv = target ?? fixed;
          const fix: FixSuggestion = {
            type: "upgrade",
            summary: `Upgrade ${name} from ${version} to ${tv} or later`,
            targetVersion: tv,
            automatable: false,
          };
          const cmds = eco ? upgradeCommands(eco, name, tv) : undefined;
          if (cmds) {
            fix.commands = cmds;
            fix.automatable = true;
          }
          f.fix = fix;
        }
        findings.push(f);
      }
    }
  }
  return { ok: true, findings: applyMaliciousRemedy(findings), errors };
}

/** Builds the osv-scanner adapter for the binary at `bin`. */
export function osvScannerAdapter(bin: string): Scanner {
  const versionText = probeTool(bin, ["--version"]);
  const version = parseVersion(versionText) ?? "unknown";
  const major = Number(version.split(".")[0]);
  return {
    id: "osv-scanner",
    version,
    async run(ctx): Promise<ScannerOutput> {
      const started = Date.now();
      if (ctx.options.offline) {
        return { findings: [], coverage: { scanner: "osv-scanner", status: "skipped", detail: "offline mode: osv-scanner needs the OSV API", durationMs: 0 } };
      }
      const args = Number.isFinite(major) && major >= 2 ? ["scan", "source", "--format", "json", "-r", "."] : ["--format", "json", "-r", "."];
      ctx.log(`osv-scanner ${version}: scanning`);
      const run = await runTool(bin, args, { cwd: ctx.root });
      const durationMs = Date.now() - started;
      if (run.error) return { findings: [], coverage: { scanner: "osv-scanner", status: "failed", detail: run.error, durationMs } };
      if (run.code === 128) return { findings: [], coverage: { scanner: "osv-scanner", status: "skipped", detail: "no packages found", durationMs } };
      if (run.code !== 0 && run.code !== 1) {
        return { findings: [], coverage: { scanner: "osv-scanner", status: "failed", detail: `exit ${run.code}: ${stderrTail(run.stderr)}`, durationMs } };
      }
      const parsed = parseOsvScannerJson(run.stdout, ctx.root);
      if (!parsed.ok) {
        return { findings: [], coverage: { scanner: "osv-scanner", status: "failed", detail: parsed.errors.join("; "), durationMs } };
      }
      const status = parsed.errors.length ? "partial" : "ran";
      return {
        findings: parsed.findings,
        coverage: { scanner: "osv-scanner", status, durationMs, ...(parsed.errors.length ? { detail: parsed.errors.slice(0, 5).join("; ") } : {}) },
        advisorySource: "network",
      };
    },
  };
}
