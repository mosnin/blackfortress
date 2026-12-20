// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// The software composition analysis scanner: lockfiles in, one dependency
// finding per (package, advisory) out, each with the smallest upgrade that
// clears every advisory on that package.

import type { Finding, PackageRef, ScanContext, Scanner, ScannerOutput, ScanInputs } from "../model.js";
import { fingerprint } from "../fingerprint.js";
import { parseLockfiles } from "./lockfiles.js";
import { OsvClient, type OsvClientOptions, type OsvVuln, type VulnLookup } from "./osv.js";
import { decideSeverity } from "./cvss.js";
import { computeFix, managerFor } from "./fix.js";
import { compareVersions } from "./version.js";

export { parseLockfiles, lockfileKind, normalizePyPIName } from "./lockfiles.js";
export { OsvClient, isRestrictedRecord } from "./osv.js";
export type { OsvVuln, OsvClientOptions, VulnLookup } from "./osv.js";
export { cvss3BaseScore, cvss2BaseScore, decideSeverity, severityFromScore } from "./cvss.js";
export { computeFix, smallestFix, isAffected, upgradeCommands } from "./fix.js";
export { compareVersions } from "./version.js";

const MAX_DESCRIPTION = 4000;
const CONCURRENCY = 8;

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
    const byAdvisory = new Map<string, { id: string; rec: OsvVuln | null; versions: PackageRef[] }>();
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
    // A fix target per installed version, using every advisory on that version.
    const fixes = new Map(
      occurrences.map((p) => {
        const advs = usable.filter((e) => e.versions.includes(p)).map((e) => e.rec ?? { id: e.id });
        return [p, computeFix(p, advs, managerOf(p.manifest))] as const;
      }),
    );
    for (const e of usable) {
      if (!e.rec) unknownRecords++;
      findings.push(makeFinding(e.id, e.rec, e.versions, fixes));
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

function makeFinding(id: string, rec: OsvVuln | null, versions: PackageRef[], fixes: Map<PackageRef, ReturnType<typeof computeFix>>): Finding {
  const pkg = versions[0]!;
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
  // The fix that clears this advisory on every installed version: the highest per-version target.
  let fix = fixes.get(pkg)!;
  for (const v of versions.slice(1)) {
    const f = fixes.get(v)!;
    if (!f.targetVersion || !fix.targetVersion) {
      if (!f.targetVersion) fix = f;
    } else if (compareVersions(v.ecosystem, f.targetVersion, fix.targetVersion) > 0) fix = f;
  }
  const descParts = [
    (rec?.details ?? rec?.summary ?? "").trim().slice(0, MAX_DESCRIPTION),
    `Installed: ${pkg.name} ${versionList.join(", ")} in ${pkg.manifest}${pkg.direct === true ? " (direct)" : pkg.direct === false ? " (transitive)" : ""}.`,
    fix.targetVersion ? `Fixed in ${fix.targetVersion}.` : "No fixed version published.",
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
