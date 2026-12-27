// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// Routine runs: scan, compare with the previous history entry, record what
// changed, and write a short report. An entry is written only after a scan
// really ran; start and finish times and git HEAD are recorded, never
// inferred. A finding that disappears from a scan whose owning scanner did
// not run fully, or did not read all of its file, is unconfirmed, not fixed.
// So is one whose line still stands. What the scan cannot prove is called "no
// longer reported"; see gone.ts.

import { existsSync, readdirSync } from "node:fs";
import { join, resolve } from "node:path";
import { compareScans, markStatus } from "../baseline.js";
import { affectedVersions, SCHEMA_VERSION, type Finding, type PackageRef, type ScanResult } from "../model.js";
import { loadPolicy } from "../policy.js";
import { sortFindings } from "../priority.js";
import { catalogText } from "../report/util.js";
import { isAdvisory } from "../sca/download.js";
import { runScan } from "../scan.js";
import type { RoutineFindingRef, RoutineOptions, RoutineReport, RoutineVersionChange } from "./types.js";
import { judgeGone } from "./gone.js";
import { standingLines } from "./oldline.js";
import { canonicalJsonLine, discovery, documentHashValid, errorMessage, findingPath, findingRef, gitHead, leftOut, mdCell, readJson, sealDocument, settled, writeFileAtomic } from "./util.js";

export const ROUTINE_SCHEMA = "blackfortress.routine.v1" as const;
export const HISTORY_DIR = join(".blackfortress", "history");
export const ROUTINE_MD = join(".blackfortress", "routine.md");
const COMMIT = /^[0-9a-f]{40,64}$/;
const ENTRY_RE = /^(\d{4}-\d{2}-\d{2}T\d{2}-\d{2}-\d{2}(?:-\d{3})?Z)-([0-9a-f]{8})(?:\.(\d+))?\.json$/;

export interface HistoryEntry {
  schema: typeof ROUTINE_SCHEMA;
  startedAt: string;
  finishedAt: string;
  git: { head: string | null };
  previous: string | null;
  diff: { added: RoutineFindingRef[]; fixed: RoutineFindingRef[]; noLongerReported?: RoutineFindingRef[]; regressed: RoutineFindingRef[]; unconfirmed: RoutineFindingRef[]; newAdvisories: RoutineFindingRef[]; versionChanges: RoutineVersionChange[]; unchanged: number };
  /** Fingerprints recorded as fixed or no longer reported and not seen since; a reappearance is a regression. */
  fixedHistory: string[];
  /** Findings of earlier runs that are gone but unconfirmed: still open until a run that covers them says otherwise. */
  carried?: Finding[];
  /** For carried findings: what of their file no scanner took in full when they were last seen. */
  carriedLeftOut?: Record<string, string>;
  /** For carried findings: the commit at which they were last seen. */
  carriedFrom?: Record<string, string>;
  scan: ScanResult;
  sha256: string;
}

/** Entry file name: UTC timestamp (filesystem safe) plus the first 8 hex of the scan's resultSha256. */
export function entryFileName(finishedAt: string, resultSha256: string): string {
  const stamp = finishedAt.replace(/:/g, "-").replace(/\./, "-");
  return `${stamp}-${resultSha256.slice(0, 8)}.json`;
}

/** History entry file names in chronological order. */
export function listHistory(dir: string): string[] {
  if (!existsSync(dir)) return [];
  const key = (n: string): string => {
    const m = ENTRY_RE.exec(n)!;
    return `${m[1]}\u0000${(m[3] ?? "1").padStart(6, "0")}\u0000${m[2]}`;
  };
  return readdirSync(dir)
    .filter((n) => ENTRY_RE.test(n))
    .sort((a, b) => (key(a) < key(b) ? -1 : key(a) > key(b) ? 1 : 0));
}

/** Reads the newest valid entry. Entries whose self hash does not match are skipped and reported. */
export function loadPreviousEntry(dir: string, notes: string[]): { name: string; entry: HistoryEntry } | null {
  const names = listHistory(dir);
  for (let i = names.length - 1; i >= 0; i--) {
    const name = names[i]!;
    try {
      const e = readJson(join(dir, name)) as HistoryEntry;
      if (e?.schema !== ROUTINE_SCHEMA || e.scan?.schema !== SCHEMA_VERSION) {
        notes.push(`history entry ${name} is not a ${ROUTINE_SCHEMA} entry; skipped`);
        continue;
      }
      if (!documentHashValid(e)) {
        notes.push(`history entry ${name} failed its self-hash check (edited by hand?); skipped`);
        continue;
      }
      return { name, entry: e };
    } catch (err) {
      notes.push(`history entry ${name} could not be read (${errorMessage(err)}); skipped`);
    }
  }
  return null;
}

function pkgKeys(p: PackageRef): string[] {
  return affectedVersions(p).map((v) => `${p.manifest}\u0000${p.ecosystem}\u0000${p.name}\u0000${v.version}`);
}

/** Dependency findings in `added` whose package was already present before in every affected version: the advisory is new, the code is not. */
export function newlyPublishedAdvisories(added: readonly Finding[], previous: ScanResult): Finding[] {
  const before = new Set(previous.packages.flatMap(pkgKeys));
  for (const f of previous.findings) if (f.package) for (const k of pkgKeys(f.package)) before.add(k);
  return added.filter((f) => isAdvisory(f) && f.package !== undefined && pkgKeys(f.package).every((k) => before.has(k)));
}

/** The previous scan together with the findings it could not confirm as gone. */
function withCarried(e: HistoryEntry): ScanResult {
  const seen = new Set(e.scan.findings.map((f) => f.fingerprint));
  const open = (e.carried ?? []).filter((f) => !seen.has(f.fingerprint));
  return open.length === 0 ? e.scan : { ...e.scan, findings: [...e.scan.findings, ...open] };
}

export async function runRoutine(opts: RoutineOptions): Promise<RoutineReport> {
  const root = resolve(opts.root);
  const now = opts.now ?? (() => new Date());
  const log = opts.log ?? (() => {});
  const notes: string[] = [];
  const startedAt = now().toISOString();
  const head = gitHead(root);
  const raw = await runScan(root, opts.scanOptions ?? {}, { ...(opts.scanHooks ?? {}), ...(opts.now && !opts.scanHooks?.now ? { now: opts.now } : {}), log: opts.scanHooks?.log ?? log });
  const finishedAt = now().toISOString();

  const dir = join(root, HISTORY_DIR);
  const prev = loadPreviousEntry(dir, notes);
  const history = new Set(prev?.entry.fixedHistory ?? []);
  const before = prev ? withCarried(prev.entry) : null;
  const scan = markStatus(raw, before, history);

  let added: Finding[] = scan.findings;
  let fixed: Finding[] = [];
  let noLongerReported: Finding[] = [];
  let unconfirmed: Finding[] = [];
  let regressed: Finding[] = [];
  let unchanged = 0;
  let advisories: Finding[] = [];
  let versionChanges: RoutineVersionChange[] = [];
  const seenLast = new Set(prev?.entry.scan.findings.map((f) => f.fingerprint));
  /** The commit an earlier finding was last seen at. */
  const seenAt = (f: Finding): string | null => (seenLast.has(f.fingerprint) ? prev!.entry.git.head : (prev!.entry.carriedFrom?.[f.fingerprint] ?? null));
  /** What the file of an earlier finding had left out when the finding was last seen. */
  const leftOutBefore = (f: Finding): string | null | undefined => (seenLast.has(f.fingerprint) ? leftOut(f.kind, findingPath(f), prev!.entry.scan.coverage) : prev!.entry.carriedLeftOut?.[f.fingerprint]);
  if (before) {
    const diff = compareScans(before, scan, history);
    added = diff.added;
    regressed = diff.regressed;
    unchanged = diff.unchanged.length;
    const isDiscovered = discovery(root, loadPolicy(root).policy);
    const isSettled = (f: Finding): boolean => {
      const p = findingPath(f);
      const gone = p !== undefined && !existsSync(join(root, p));
      // A file that is there and was not handed to a scanner says nothing.
      if (p !== undefined && !gone && f.kind !== "policy" && !isDiscovered(p)) return false;
      return settled(f.kind, p, scan.coverage, { gone, before: leftOutBefore(f) });
    };
    const examined = diff.fixed.filter(isSettled);
    const standing = new Map([...new Set(examined.map(seenAt))].flatMap((commit) => [...standingLines(root, commit !== null && COMMIT.test(commit) ? commit : null, examined.filter((f) => seenAt(f) === commit), false)]));
    const outcome = new Map(examined.map((f) => [f, judgeGone(f, scan, standing.get(f.fingerprint)).outcome]));
    fixed = examined.filter((f) => outcome.get(f) === "fixed");
    noLongerReported = examined.filter((f) => outcome.get(f) === "no-longer-reported");
    unconfirmed = diff.fixed.filter((f) => !fixed.includes(f) && !noLongerReported.includes(f));
    const changes = new Map(diff.versionChanges.map((c) => [c.fingerprint, c]));
    versionChanges = sortFindings(scan.findings.filter((f) => changes.has(f.fingerprint))).map((f) => {
      const c = changes.get(f.fingerprint)!;
      return { ...findingRef(f), resolved: c.resolved, introduced: c.introduced };
    });
    advisories = newlyPublishedAdvisories(added, before);
  } else {
    notes.push("no previous history entry: every finding is reported as added");
  }
  const present = new Set(scan.findings.map((f) => f.fingerprint));
  for (const f of [...fixed, ...noLongerReported]) history.add(f.fingerprint);
  const fixedHistory = [...history].filter((fp) => !present.has(fp)).sort();

  const refs = (list: readonly Finding[]): RoutineFindingRef[] => sortFindings([...list]).map(findingRef);
  const carriedLeftOut = Object.fromEntries(unconfirmed.flatMap((f) => (typeof leftOutBefore(f) === "string" ? [[f.fingerprint, leftOutBefore(f) as string]] : [])));
  const carriedFrom = Object.fromEntries(unconfirmed.flatMap((f) => (seenAt(f) === null ? [] : [[f.fingerprint, seenAt(f)!]])));
  const entry = sealDocument<HistoryEntry>({
    schema: ROUTINE_SCHEMA,
    startedAt,
    finishedAt,
    git: { head },
    previous: prev?.name ?? null,
    diff: { added: refs(added), fixed: refs(fixed), noLongerReported: refs(noLongerReported), regressed: refs(regressed), unconfirmed: refs(unconfirmed), newAdvisories: refs(advisories), versionChanges, unchanged },
    fixedHistory,
    ...(unconfirmed.length > 0 ? { carried: unconfirmed } : {}),
    ...(Object.keys(carriedLeftOut).length > 0 ? { carriedLeftOut } : {}),
    ...(Object.keys(carriedFrom).length > 0 ? { carriedFrom } : {}),
    scan,
    sha256: "",
  });
  let name = entryFileName(finishedAt, scan.resultSha256);
  for (let i = 2; existsSync(join(dir, name)); i++) name = entryFileName(finishedAt, scan.resultSha256).replace(/\.json$/, `.${i}.json`);
  const entryPath = join(dir, name);
  writeFileAtomic(entryPath, canonicalJsonLine(entry), root);

  const report: RoutineReport = {
    startedAt,
    finishedAt,
    gitHead: head,
    verdict: scan.verdict,
    exitCode: scan.verdict === "pass" ? 0 : 1,
    entryPath,
    markdownPath: join(root, ROUTINE_MD),
    previousEntry: prev?.name ?? null,
    added: entry.diff.added,
    fixed: entry.diff.fixed,
    noLongerReported: refs(noLongerReported),
    regressed: entry.diff.regressed,
    unconfirmed: entry.diff.unconfirmed,
    newAdvisories: entry.diff.newAdvisories,
    versionChanges: entry.diff.versionChanges,
    unchanged,
    scan,
    notes,
  };
  writeFileAtomic(report.markdownPath, routineMarkdown(report, name), root);
  return report;
}

function section(lines: string[], title: string, list: readonly RoutineFindingRef[]): void {
  lines.push(`## ${title} (${list.length})`, "");
  if (list.length === 0) {
    lines.push("None.", "");
    return;
  }
  lines.push("| Severity | Rule | Where | Fingerprint |", "|---|---|---|---|");
  for (const f of list) lines.push(`| ${f.severity}${f.exploited ? ", exploited" : ""} | ${mdCell(f.ruleId)} | ${mdCell(f.package ?? f.path ?? "")} | \`${f.fingerprint}\` |`);
  lines.push("");
}

export function routineMarkdown(r: RoutineReport, entryName: string): string {
  const lines: string[] = [];
  lines.push("# BlackFortress routine", "");
  lines.push(`- Verdict: **${r.verdict}** (suggested exit code ${r.exitCode})`);
  lines.push(`- Started: ${r.startedAt}`);
  lines.push(`- Finished: ${r.finishedAt}`);
  lines.push(`- git HEAD: ${r.gitHead ?? "not available"}`);
  lines.push(`- Scan resultSha256: \`${r.scan.resultSha256}\``);
  lines.push(`- History entry: .blackfortress/history/${entryName}`);
  lines.push(`- Previous entry: ${r.previousEntry ?? "none"}`);
  lines.push(`- Coverage: ${r.scan.coverage.map((c) => `${c.scanner} ${c.status}`).join(", ")}`);
  lines.push(`- Unchanged findings: ${r.unchanged}`, "");
  if (r.verdict === "hold") lines.push("Coverage was incomplete: a clean result from this run proves nothing about the parts that were not scanned.", "");
  const catalog = catalogText(r.scan.inputs.prioritization?.exploited);
  if (catalog !== "") lines.push(mdCell(catalog, 600), "");
  section(lines, "Regressed", r.regressed);
  section(lines, "New", r.added);
  section(lines, "Newly published advisories on unchanged packages", r.newAdvisories);
  if (r.versionChanges.length > 0) {
    lines.push(`## Known findings, other installed versions (${r.versionChanges.length})`, "", "| Severity | Rule | Now affected | New since last run | Gone since last run |", "|---|---|---|---|---|");
    for (const c of r.versionChanges) lines.push(`| ${c.severity} | ${mdCell(c.ruleId)} | ${mdCell(c.package ?? "")} | ${mdCell(c.introduced.join(", ") || "none")} | ${mdCell(c.resolved.join(", ") || "none")} |`);
    lines.push("");
  }
  section(lines, "Fixed", r.fixed);
  section(lines, "No longer reported, which is no proof of a repair", r.noLongerReported ?? []);
  section(lines, "Gone but unconfirmed (the scanner did not run fully, did not read all of the file, or the reported line still stands)", r.unconfirmed);
  if (r.notes.length > 0) {
    lines.push("## Notes", "");
    for (const n of r.notes) lines.push(`- ${mdCell(n, 400)}`);
    lines.push("");
  }
  return lines.join("\n");
}
