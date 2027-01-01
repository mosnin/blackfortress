// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// The software composition analysis scanner: lockfiles in, one dependency
// finding per (package, advisory) out. A finding lists every installed version
// of the package the advisory hits, each with the smallest upgrade that
// clears every advisory on it that its release line has a fix for.

import { affectedVersions, type AffectedVersion, type Finding, type FixSuggestion, type PackageRef, type ScanContext, type Scanner, type ScannerOutput, type ScanInputs, type UnreadFile } from "../model.js";
import { NOT_READ_RULE_ID, notReadIgnore } from "../policy.js";
import { fingerprint } from "../fingerprint.js";
import { sha256 } from "../hash.js";
import { WRONG_DOWNLOAD_RULE_ID } from "./download.js";
import { parseLockfiles, shownAddress, webAddress, type LockfileParseResult, type WrongDownload } from "./lockfiles.js";
import { declaredBeside, findUnlockedManifests, isAsidePath, pinnedByRequirements } from "./manifests.js";
import { applyMaliciousRemedy } from "./malicious.js";
import { OsvClient, type OsvClientOptions, type OsvVuln, type VulnLookup } from "./osv.js";
import { decideSeverity } from "./cvss.js";
import { combinedFix, computeFix, describeFixed, describeInstalled, managerFor, type PackageManager } from "./fix.js";
import { compareVersions, sameLine } from "./version.js";

export { parseLockfiles, lockfileKind, normalizePyPIName } from "./lockfiles.js";
export { OsvClient, isRestrictedRecord } from "./osv.js";
export type { OsvVuln, OsvClientOptions, VulnLookup } from "./osv.js";
export { cvss3BaseScore, cvss2BaseScore, decideSeverity, severityFromScore } from "./cvss.js";
export { combinedFix, computeFix, smallestFix, isAffected, upgradeCommands } from "./fix.js";
export { isMaliciousAdvisory, maliciousFix } from "./malicious.js";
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
  const parsed = parseLockfiles(ctx.files, (ctx.withheldManifests ?? []).map((w) => w.file));
  for (const e of parsed.errors) ctx.log(`sca: ${e}`);
  const unchecked = uncheckedFiles(ctx, parsed);
  if (parsed.lockfiles.length === 0) {
    const status = unchecked.open.length > 0 ? "partial" : "skipped";
    return { findings: [], coverage: { scanner: "sca", status, ...notRead(unchecked.open), ...incomplete(unchecked.files), detail: ["no lockfiles found", ...unchecked.notes].join("; "), filesExamined: 0, durationMs: Date.now() - t0 }, packages: [], advisorySource: "offline" };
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
  const unknownRecords: string[] = [];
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
      if (!e.rec) unknownRecords.push(`${e.id} for ${e.versions[0]!.manifest}`);
      findings.push(makeFinding(e, fixFor, managerOf(e.versions[0]!.manifest)));
    }
  }

  findings.push(...wrongDownloads(parsed.wrongDownloads));
  findings.sort((a, b) => (a.location?.path ?? "").localeCompare(b.location?.path ?? "") || (a.package?.name ?? "").localeCompare(b.package?.name ?? "") || a.ruleId.localeCompare(b.ruleId));

  const gaps: string[] = [];
  if (unmatched > 0) {
    const where = parsed.packages.filter((p) => idsFor.get(`${p.ecosystem}\u0000${p.name}\u0000${p.version}`) === null).map((p) => p.manifest);
    gaps.push(`${unmatched} of ${queries.length} packages not matched against advisories${ctx.options.offline ? " (offline, not in cache)" : ""} in ${capped(where)}`);
  }
  if (unknownRecords.length > 0) gaps.push(`${unknownRecords.length} advisory records unavailable: ${capped(unknownRecords)}`);
  const base = `${parsed.packages.length} packages from ${parsed.lockfiles.length} lockfiles, ${parsed.unresolved} unresolved (workspace, link, path, git or unpinned), ${findings.length} findings`;
  const status = gaps.length > 0 || unchecked.open.length > 0 ? "partial" : "ran";
  const notes = [...gaps, ...unchecked.notes];
  return {
    findings: applyMaliciousRemedy(findings),
    coverage: { scanner: "sca", status, ...(gaps.length === 0 ? notRead(unchecked.open) : {}), ...incomplete(unchecked.files), ...(parsed.notCompared.length > 0 ? { notCompared: parsed.notCompared } : {}), detail: [base, ...notes].join("; "), filesExamined: parsed.lockfiles.length, durationMs: Date.now() - t0 },
    packages: parsed.packages,
    advisorySource: advisorySource(client, ctx.options.offline),
  };
}

const notRead = (open: UnreadFile[]): { notRead?: UnreadFile[] } => (open.length > 0 ? { notRead: open } : {});
const incomplete = (files: UnreadFile[]): { incompleteFiles?: UnreadFile[] } => (files.length > 0 ? { incompleteFiles: files } : {});

const MAX_NAMED = 5;

/** The distinct entries, joined, with a count instead of the rest when there are many. */
function capped(list: readonly string[]): string {
  const all = [...new Set(list)];
  return all.slice(0, MAX_NAMED).join(", ") + (all.length > MAX_NAMED ? ` and ${all.length - MAX_NAMED} more` : "");
}

const named = (list: readonly UnreadFile[]): string => capped(list.map((g) => `${g.path} (${g.reason})`));

/** U+FFFD means the text is not all there is to the file, so its hash would not prove it unchanged. */
const withHash = (g: UnreadFile, text: string | undefined): UnreadFile => (text === undefined || text.includes("\uFFFD") ? g : { ...g, sha256: sha256(text) });

/** Lockfiles that mean nothing without a package.json in the same directory. */
const NEEDS_PACKAGE_JSON: ReadonlySet<string> = new Set(["package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock"]);

/**
 * Every lockfile and manifest whose dependencies this scan did not check, as
 * coverage notes. `open` has those no unexpired ignore accepts; they hold the
 * scan. `files` has all of them.
 */
function uncheckedFiles(ctx: ScanContext, parsed: LockfileParseResult): { notes: string[]; open: UnreadFile[]; files: UnreadFile[] } {
  const withheld = ctx.withheldManifests ?? [];
  const byPath = new Map([...withheld.map((w) => w.file), ...ctx.files].map((f) => [f.path, f]));
  const readFile = (path: string): string | undefined => {
    try {
      return byPath.get(path)?.read();
    } catch {
      return undefined;
    }
  };
  const all = new Map<string, string>();
  const add = (g: UnreadFile): void => {
    if (!all.has(g.path)) all.set(g.path, g.reason);
  };
  for (const g of ctx.unreadLockfiles ?? []) add(g);
  const aside: UnreadFile[] = [];
  for (const g of parsed.gaps) {
    // Test input: a JavaScript package manager installs nothing from a lockfile that has no package.json beside it.
    const slash = g.path.lastIndexOf("/") + 1;
    if (NEEDS_PACKAGE_JSON.has(g.path.slice(slash)) && isAsidePath(g.path) && !byPath.has(`${g.path.slice(0, slash)}package.json`)) aside.push(g);
    else add(g);
  }

  // A lockfile without a single package beside a manifest that has some.
  const filled = new Set(parsed.packages.map((p) => p.manifest));
  for (const path of parsed.lockfiles) {
    const beside = filled.has(path) ? null : declaredBeside(path, readFile);
    if (beside) add({ path, reason: `no packages in it, but ${beside.manifest} declares ${beside.count}` });
  }

  // Of a file whose only gap is that some requirements have no version, those names are what was left out.
  const namesLeftOut = new Map<string, string>();
  const otherGaps = new Set([...all.keys(), ...aside.map((g) => g.path)]);
  const pinned = pinnedByRequirements(parsed.packages);
  // Where the environment marker of a pin does not hold, pip takes any version.
  const always = pinnedByRequirements(parsed.packages.filter((p) => !p.conditional));
  for (const u of parsed.unpinned) {
    const dir = u.path.slice(0, u.path.lastIndexOf("/") + 1);
    // A real Python lockfile beside it, or a pin in a sibling file, says what gets installed.
    if (["poetry.lock", "uv.lock", "Pipfile.lock"].some((n) => byPath.has(dir + n))) continue;
    const loose = [...new Set(u.names)].filter((n) => !always.get(dir)?.has(n));
    if (loose.length === 0) continue;
    if (!otherGaps.has(u.path)) namesLeftOut.set(u.path, sha256(loose.sort().join("\n")));
    const gap = { path: u.path, reason: `${loose.length} ${loose.length === 1 ? "requirement" : "requirements"} without an exact version` };
    if (byPath.get(u.path)?.inSkipDir || isAsidePath(u.path)) aside.push(gap);
    else add(gap);
  }
  const manifests = findUnlockedManifests({ files: ctx.files, withheld, unread: new Set((ctx.unreadLockfiles ?? []).map((g) => g.path)), pinned });
  for (const g of manifests.gaps) add(g);
  aside.push(...manifests.aside);

  const today = ctx.now?.() ?? new Date();
  const open: UnreadFile[] = [];
  const accepted: UnreadFile[] = [];
  for (const [path, reason] of all) (notReadIgnore(ctx.policy, path, today) ? accepted : open).push({ path, reason });
  for (const g of open) ctx.log(`sca: not checked: ${g.path}: ${g.reason}`);

  const notes: string[] = [];
  const broken = parsed.errors.length;
  if (open.length > 0) {
    notes.push(`dependencies not checked: ${named(open)}. To accept that, add an ignore with the path, ruleId ${NOT_READ_RULE_ID}, a reason and an expiry`);
    if (broken > 0) notes.push(`${broken} lockfiles failed to parse`);
  }
  if (accepted.length > 0) notes.push(`not checked, accepted by an ignore: ${named(accepted)}`);
  if (aside.length > 0) notes.push(`not checked, in test or example directories: ${named(aside)}`);
  const hashed = (g: UnreadFile): UnreadFile => (byPath.has(g.path) ? withHash(g, readFile(g.path)) : g);
  const files = [...new Map([...aside, ...accepted, ...open].map((g) => [g.path, g])).values()].map((g) => {
    const names = namesLeftOut.get(g.path);
    return names === undefined ? hashed(g) : { ...g, sha256: names };
  });
  return { notes, open: open.map(hashed), files };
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

/** One finding per package and address in each lockfile, at the lines that hold the address. */
function wrongDownloads(entries: readonly WrongDownload[]): Finding[] {
  const out = new Map<string, Finding>();
  for (const w of entries) {
    const packageKey = `${w.ecosystem}/${w.name}`;
    // The address without its credential and its hash. It is hashed here, so that an ignore covers no later address.
    const matched = `${w.version} ${w.address.replace(/^([a-z+]+:\/\/)[^/]*@/i, "$1").split("#")[0]!}`;
    const fp = fingerprint({ kind: "dependency", ruleId: WRONG_DOWNLOAD_RULE_ID, path: w.path, packageKey, matched });
    const location = { path: w.path, ...(w.line === undefined ? {} : { startLine: w.line }) };
    const known = out.get(fp);
    if (known) {
      if (w.line !== undefined) (known.otherLocations ??= []).push(location);
      continue;
    }
    const at = shownAddress(w.address);
    const host = webAddress(w.address)?.split("/")[0] ?? at;
    const other = w.names && `${w.names.name} ${w.names.version}`;
    out.set(fp, {
      fingerprint: fp,
      kind: "dependency",
      ruleId: WRONG_DOWNLOAD_RULE_ID,
      title: `${w.name}@${w.version}: ${other ? `the lockfile downloads ${other} instead` : "the lockfile downloads something that does not name this release"} (${host})`,
      description: [
        `The entry states ${w.name} ${w.version} and has the address ${at}. Package managers follow the address, so ${other ? `${other} gets installed` : "whatever is there gets installed"} while a review shows ${w.name} ${w.version}.`,
        "Advisories are compared with versions, so nothing is known about what this entry installs, and no finding about the package counts as fixed by it.",
        "A registry of your own is recognized when its addresses name the package and the version. If this one does not do that, accept it with an ignore that names the path and this rule.",
      ].join("\n\n"),
      severity: "high",
      confidence: 0.9,
      location,
      package: { ecosystem: w.ecosystem, name: w.name, version: w.version, manifest: w.path, ...(w.direct === undefined ? {} : { direct: w.direct }) },
      cwe: ["CWE-829"],
      fix: { type: "edit", summary: `Find out how the address got into ${w.path}. Then remove the entry and let the package manager write it again from the registry with lifecycle scripts off, or name the address in the manifest if it is meant.`, automatable: false },
      source: "bf-sca",
    });
  }
  return [...out.values()];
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
  // The id alone settles a malicious package, so this holds without the record too.
  const sev = decideSeverity(rec ?? { id });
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
    confidence: sev.basis === "malicious" ? 0.95 : rec ? (sev.basis === "default" ? 0.8 : 0.95) : 0.6,
    location: { path: pkg.manifest },
    package: pkg,
    references,
    fix,
    source: "bf-sca",
  };
  if (cwe.length) f.cwe = cwe;
  if (sev.cvss) f.cvss = sev.cvss;
  return f;
}
