// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// The software composition analysis scanner: lockfiles in, one dependency
// finding per (package, advisory) out. A finding lists every installed version
// of the package the advisory hits, each with the smallest upgrade that
// clears every advisory on it that its release line has a fix for.

import { affectedVersions, type AffectedVersion, type Finding, type FixSuggestion, type PackageRef, type ScanContext, type Scanner, type ScannerOutput, type ScanInputs } from "../model.js";
import { fingerprint } from "../fingerprint.js";
import { parseLockfiles } from "./lockfiles.js";
import { OsvClient, type OsvClientOptions, type OsvVuln, type VulnLookup } from "./osv.js";
import { decideSeverity } from "./cvss.js";
import { combinedFix, computeFix, describeFixed, describeInstalled, managerFor, type PackageManager } from "./fix.js";
import { compareVersions, sameLine } from "./version.js";

export { parseLockfiles, lockfileKind, normalizePyPIName } from "./lockfiles.js";
export { OsvClient, isRestrictedRecord } from "./osv.js";
export type { OsvVuln, OsvClientOptions, VulnLookup } from "./osv.js";
export { cvss3BaseScore, cvss2BaseScore, decideSeverity, severityFromScore } from "./cvss.js";
export { combinedFix, computeFix, smallestFix, isAffected, upgradeCommands } from "./fix.js";
export { compareVersions } from "./version.js";

const MAX_DESCRIPTION = 4000;
const CONCURRENCY = 8;
/** Ecosystems whose default ranges treat a major (or a 0.x minor) as breaking. */
const LINE_ECOSYSTEMS: ReadonlySet<string> = new Set(["npm", "crates.io"]);

/** Options a caller may pass for tests or embedding; the scanner itself uses ctx.options. */
export function createScaScanner(clientOptions: Partial<OsvClientOptions> = {}): Scanner {
  return {
    id: "sca",
    version: "1",
    run: (ctx) => runSca(ctx, clientOptions),
  };
}

export const scaScanner: Scanner = createScaScanner();

function packageKey(p: PackageRef): string {
  return p.ecosystem + "/" + p.name;
}

async function mapLimit<T, R>(items: T[], limit: number, fn: (t: T) => Promise<R>): Promise<R[]> {
  const out = new Array<R>(items.length);
  let next = 0;
  const worker = async (): Promise<void> => {
    while (next < items.length) {
      const i = next++;
      out[i] = await fn(items[i]!);
    }
  };
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, worker));
  return out;
}

export async function runSca(ctx: ScanContext, clientOptions: Partial<OsvClientOptions> = {}): Promise<ScannerOutput> {
  const t0 = Date.now();
  const parsed = parseLockfiles(ctx.files);
  for (const e of parsed.errors) ctx.log(`sca: ${e}`);
  if (parsed.lockfiles.length === 0) {
    return { findings: [], coverage: { scanner: "sca", status: "skipped", detail: "no lockfiles found", filesExamined: 0, durationMs: Date.now() - t0 }, packages: [], advisorySource: "offline" };
  }
  const client = new OsvClient({ cacheDir: ctx.options.cacheDir, offline: ctx.options.offline, log: ctx.log, ...clientOptions });

  // One query per distinct (ecosystem, name, version).
  const uniq = new Map<string, { ecosystem: string; name: string; version: string }>();
  for (const p of parsed.packages) uniq.set(`${p.ecosystem}\u0000${p.name}\u0000${p.version}`, { ecosystem: p.ecosystem, name: p.name, version: p.version });
  const queries = [...uniq.values()];
  const answers = await client.queryPackages(queries);
  const idsFor = new Map<string, string[] | null>();
  queries.forEach((q, i) => idsFor.set(`${q.ecosystem}\u0000${q.name}\u0000${q.version}`, answers[i] ?? null));
  const unmatched = answers.filter((a) => a === null).length;

  const allIds = [...new Set(answers.flatMap((a) => a ?? []))].sort();
  const looked = await mapLimit(allIds, CONCURRENCY, (id) => client.lookupVuln(id));
  const records = new Map<string, VulnLookup>(allIds.map((id, i) => [id, looked[i] ?? { rec: null, reason: "missing" }]));

  const lockTexts = new Map<string, string>();
  const managerOf = (manifest: string) => {
    if (!lockTexts.has(manifest)) {
      const f = ctx.files.find((x) => x.path === manifest);
      let text = "";
      try {
        text = f ? f.read() : "";
      } catch {
        text = "";
      }
      lockTexts.set(manifest, text);
    }
    return managerFor(manifest, lockTexts.get(manifest));
  };

  // Group occurrences by (manifest, package key) so that several installed
  // versions of one package share a fingerprint and a single fix target.
  const groups = new Map<string, PackageRef[]>();
  for (const p of parsed.packages) {
    const ids = idsFor.get(`${p.ecosystem}\u0000${p.name}\u0000${p.version}`);
    if (!ids || ids.length === 0) continue;
    const k = p.manifest + "\u0000" + packageKey(p);
    const list = groups.get(k) ?? [];
    list.push(p);
    groups.set(k, list);
  }

  const findings: Finding[] = [];
  let unknownRecords = 0;
  for (const occurrences of groups.values()) {
    occurrences.sort((a, b) => compareVersions(a.ecosystem, a.version, b.version));
    const byAdvisory = new Map<string, AdvisoryHits>();
    for (const p of occurrences) {
      for (const id of idsFor.get(`${p.ecosystem}\u0000${p.name}\u0000${p.version}`) ?? []) {
        const look = records.get(id);
        // Restricted-source and withdrawn records are not reported.
        if (!look || look.reason === "restricted" || look.reason === "withdrawn") continue;
        const e = byAdvisory.get(id) ?? { id, rec: look.rec, versions: [] };
        e.versions.push(p);
        byAdvisory.set(id, e);
      }
    }
    // Records that could not be fetched still produce a low-detail finding.
    const usable = [...byAdvisory.values()];
    // The fix for one advisory on one installed version: the smallest upgrade
    // that clears every advisory on that version. When that leaves the
    // installed release line only because of other advisories, the ones fixed
    // on the line get the smallest upgrade that clears all of those. When one
    // of the others has no fix at all, fall back to the smallest upgrade that
    // clears this one, so a published fix is never reported as missing.
    const targets = new Map<PackageRef, { all: FixSuggestion; onLine: FixSuggestion | null; here: Set<AdvisoryHits> }>();
    const fixFor: FixLookup = (p, e) => {
      let t = targets.get(p);
      if (!t) {
        const hits = usable.filter((x) => x.versions.includes(p));
        const fix = (list: AdvisoryHits[]): FixSuggestion => computeFix(p, list.map((x) => x.rec ?? { id: x.id }), managerOf(p.manifest));
        const stays = (f: FixSuggestion): boolean => f.targetVersion !== undefined && sameLine(p.version, f.targetVersion);
        const all = fix(hits);
        t = { all, onLine: null, here: new Set() };
        if (LINE_ECOSYSTEMS.has(p.ecosystem) && !stays(all)) {
          const here = hits.filter((x) => x.rec && stays(fix([x])));
          const onLine = here.length > 0 ? fix(here) : null;
          if (onLine && stays(onLine)) t = { all, onLine, here: new Set(here) };
        }
        targets.set(p, t);
      }
      if (t.onLine && t.here.has(e)) return t.onLine;
      return t.all.targetVersion !== undefined || !e.rec ? t.all : computeFix(p, [e.rec], managerOf(p.manifest));
    };
    for (const e of usable) {
      if (!e.rec) unknownRecords++;
      findings.push(makeFinding(e, fixFor, managerOf(e.versions[0]!.manifest)));
    }
  }

  findings.sort((a, b) => (a.location?.path ?? "").localeCompare(b.location?.path ?? "") || (a.package?.name ?? "").localeCompare(b.package?.name ?? "") || a.ruleId.localeCompare(b.ruleId));

  const gaps: string[] = [];
  if (unmatched > 0) gaps.push(`${unmatched} of ${queries.length} packages not matched against advisories${ctx.options.offline ? " (offline, not in cache)" : ""}`);
  if (unknownRecords > 0) gaps.push(`${unknownRecords} advisory records unavailable`);
  if (parsed.errors.length > 0) gaps.push(`${parsed.errors.length} lockfiles failed to parse`);
  const base = `${parsed.packages.length} packages from ${parsed.lockfiles.length} lockfiles, ${parsed.unresolved} unresolved (workspace, link, path, git or unpinned), ${findings.length} findings`;
  const status = gaps.length > 0 ? "partial" : "ran";
  return {
    findings,
    coverage: { scanner: "sca", status, detail: gaps.length ? `${base}; ${gaps.join("; ")}` : base, filesExamined: parsed.lockfiles.length, durationMs: Date.now() - t0 },
    packages: parsed.packages,
    advisorySource: advisorySource(client, ctx.options.offline),
  };
}

function advisorySource(client: OsvClient, offline: boolean): ScanInputs["advisorySource"] {
  const { network, cache } = client.stats;
  if (network > 0 && cache > 0) return "mixed";
  if (network > 0) return "network";
  if (cache > 0) return "cache";
  return offline ? "offline" : "network";
}

/** One advisory and every installed version it hits in one manifest, lowest first. */
interface AdvisoryHits {
  id: string;
  rec: OsvVuln | null;
  versions: PackageRef[];
}

type FixLookup = (p: PackageRef, e: AdvisoryHits) => FixSuggestion;

function makeFinding(e: AdvisoryHits, fixFor: FixLookup, manager: PackageManager | undefined): Finding {
  const { id, rec, versions } = e;
  const affected = versions.map((v): AffectedVersion => {
    const [entry] = affectedVersions(v);
    const target = fixFor(v, e).targetVersion;
    return target === undefined ? entry! : { ...entry!, targetVersion: target };
  });
  // A copy: the package inventory shares the original object.
  const pkg: PackageRef = { ...versions[0]!, affected };
  const aliases = rec?.aliases ?? [];
  const ghsa = id.startsWith("GHSA-") ? id : aliases.find((a) => a.startsWith("GHSA-"));
  const ruleId = ghsa ?? id;
  const refs = [id, ...aliases, ...(rec?.references ?? []).map((r) => r.url).filter((u): u is string => typeof u === "string")];
  const references = [...new Set(refs)];
  const sev = rec ? decideSeverity(rec) : { severity: "medium" as const, basis: "default" as const, confidence: 0.5 };
  const cweRaw = rec?.database_specific?.["cwe_ids"];
  const cwe = Array.isArray(cweRaw) ? cweRaw.filter((c): c is string => typeof c === "string") : [];
  const summary = rec?.summary?.trim() || (rec?.details ?? "").trim().split(/\r?\n/)[0]?.slice(0, 200) || (rec ? id : `${id} (advisory details unavailable offline)`);
  const versionList = versions.map((v) => v.version);
  const fix = versions.length === 1 ? fixFor(versions[0]!, e) : combinedFix(pkg, manager);
  const descParts = [
    (rec?.details ?? rec?.summary ?? "").trim().slice(0, MAX_DESCRIPTION),
    describeInstalled(pkg),
    describeFixed(pkg),
    `Advisory: ${id}${aliases.length ? " (" + aliases.join(", ") + ")" : ""}. Severity basis: ${sev.basis}.`,
  ].filter(Boolean);
  const f: Finding = {
    fingerprint: fingerprint({ kind: "dependency", ruleId, path: pkg.manifest, packageKey: packageKey(pkg) }),
    kind: "dependency",
    ruleId,
    title: `${pkg.name}@${versionList.join(", ")}: ${summary}`,
    description: descParts.join("\n\n"),
    severity: sev.severity,
    confidence: rec ? (sev.basis === "default" ? 0.8 : 0.95) : 0.6,
    location: { path: pkg.manifest },
    package: pkg,
    references,
    fix,
    source: "bf-sca",
  };
  if (cwe.length) f.cwe = cwe;
  if ("cvss" in sev && sev.cvss) f.cvss = sev.cvss;
  return f;
}
