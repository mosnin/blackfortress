// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// The two documents a person reads: RISKS.md, which lists what is open, and
// the digest, which says what changed. Everything that came out of a
// repository or an advisory goes into a code span, where mentions, links,
// images and HTML are inert.

import { sha256 } from "../hash.js";
import { mdCell } from "../harness/util.js";
import { affectedVersions, type Finding, type Severity } from "../model.js";
import { priorityOf, sortFindings } from "../priority.js";
import { counts, gapScanners, listed, openFindings, plain, tally, toFinding, type Alert, type RepoLedger } from "./ledger.js";

const MAX_RISK_ROWS = 500;
const MAX_FINDING_LINES = 100;
const MAX_LINES_PER_REPO = 20;
const MAX_NAMES = 5;
/** GitHub takes 65,536 characters in a comment. */
const MAX_COMMENT = 60_000;

/** A code span that its content cannot leave. */
export function code(s: string, max = 200): string {
  return "`" + (mdCell(plain(s, max), max).replace(/\\\|/g, "/").replace(/\\+$/, "").trim() || " ") + "`";
}

/** What a finding is about: the package and its manifest, or the file. */
export function where(f: Finding): string {
  if (f.package) return `${f.package.name}@${affectedVersions(f.package).map((v) => v.version).join(", ")} in ${f.package.manifest}`;
  return f.location?.path ?? "";
}

export interface RepoStatus {
  repo: string;
  /** Null when it could not be read. */
  ledger: RepoLedger | null;
  /** Why this run did not scan it. */
  problem: string | null;
  /** Fingerprints this run showed to be fixed. */
  fixed?: readonly string[];
  /** Fingerprints this run does not report any more, without a proof. */
  noLongerReported?: readonly string[];
}

export interface Digest {
  id: string;
  body: string;
}

const RUN_LINE = /^Run ([0-9a-f]{16})$/;

/** The ids of digests in a comment. Only a whole line counts, and everything quoted sits behind other text on its line. */
export function digestIds(comment: string): string[] {
  return comment.split(/\r?\n/).flatMap((l) => RUN_LINE.exec(l)?.[1] ?? []);
}

interface Entry {
  why: string;
  rule: string;
  title: string;
  severity: Severity;
  /** What ranks it above its severity. */
  mark: string;
  alerts: { repo: string; finding: Finding }[];
}

/** One entry per reason and rule, in the order of its most urgent finding: an advisory that hits ten repositories is one piece of news. */
function entries(alerts: readonly Alert[]): Entry[] {
  const why = new Map(alerts.flatMap((a) => (a.finding ? [[a.finding, a] as const] : [])));
  const out = new Map<string, Entry>();
  for (const f of sortFindings([...why.keys()])) {
    const a = why.get(f)!;
    const key = `${a.why}\u0000${f.ruleId}\u0000${f.severity}`;
    const e = out.get(key) ?? { why: a.why, rule: f.ruleId, title: headline(f), severity: f.severity, mark: mark(f), alerts: [] };
    e.alerts.push({ repo: a.repo, finding: f });
    out.set(key, e);
  }
  return [...out.values()];
}

function mark(f: Finding): string {
  const p = priorityOf(f);
  return `${p.malware ? ", known malware" : ""}${p.exploited ? ", exploited in the wild" : ""}`;
}

/** The title without the package version in front: the places name the versions, and they can differ. */
function headline(f: Finding): string {
  const cut = f.package && f.title.startsWith(`${f.package.name}@`) ? f.title.indexOf(": ") : -1;
  return cut < 0 ? f.title : f.title.slice(cut + 2);
}

const joined = (list: readonly string[]): string => list.slice(0, MAX_NAMES).join(", ") + (list.length > MAX_NAMES ? ` and ${list.length - MAX_NAMES} more` : "");

const lastSeen = (l: RepoLedger | null): string => (l?.lastScan ? l.lastScan.at : "never");

/**
 * The entries that are written out. First every repository gets its most
 * urgent ones up to a limit, then what room is left is filled in order. So a
 * repository with a thousand findings takes no room from one with a single one.
 */
function chosen(all: readonly Entry[]): Entry[] {
  const lines = new Map<string, number>();
  const out = new Set<Entry>();
  const take = (e: Entry): void => {
    out.add(e);
    for (const repo of new Set(e.alerts.map((a) => a.repo))) lines.set(repo, (lines.get(repo) ?? 0) + 1);
  };
  for (const e of all) if (out.size < MAX_FINDING_LINES && e.alerts.some((a) => (lines.get(a.repo) ?? 0) < MAX_LINES_PER_REPO)) take(e);
  for (const e of all) if (out.size < MAX_FINDING_LINES && !out.has(e)) take(e);
  return all.filter((e) => out.has(e));
}

/** Lines about findings. Whatever is not written out is counted, for every repository it concerns: each alert is told only once. */
function findingLines(alerts: readonly Alert[]): string[] {
  const all = entries(alerts);
  const shown = new Set(chosen(all));
  const rest = new Map<string, Finding[]>();
  const lines: string[] = [];
  for (const e of all) {
    const named = shown.has(e) ? e.alerts.slice(0, MAX_NAMES) : [];
    for (const a of e.alerts.slice(named.length)) rest.set(a.repo, [...(rest.get(a.repo) ?? []), a.finding]);
    if (named.length > 0) lines.push(`- **${e.severity}**, ${e.why}${e.mark}: ${code(e.rule, 100)} ${code(e.title, 160)} in ${named.map((a) => `${code(a.repo)} ${code(where(a.finding))}`).join(", ")}${e.alerts.length > named.length ? ` and ${e.alerts.length - named.length} more` : ""}`);
  }
  for (const [repo, list] of rest) {
    const exploited = list.filter((f) => priorityOf(f).exploited).length;
    lines.push(`- ${code(repo)}, not named above: ${listed(tally(list), "low")}${exploited > 0 ? `, ${exploited} exploited in the wild` : ""}. \`RISKS.md\` lists the open ones.`);
  }
  return lines;
}

/** One line per repository: a repository says several things of a kind at most in its own line. */
function perRepo(list: readonly Alert[]): string[] {
  const by = new Map<string, string[]>();
  for (const a of list) by.set(a.repo, [...(by.get(a.repo) ?? []), a.detail ?? ""]);
  return [...by].map(([repo, details]) => `- ${code(repo)}: ${joined(details.map((d) => code(d, 600)))}`);
}

/**
 * The digests for these alerts: none when there is nothing to say, one as a
 * rule, more when it does not fit one comment. An alert is told only once, so
 * nothing is cut off at the end. `base` is the state commit the run started
 * from, so no two runs share an id.
 */
export function makeDigests(alerts: readonly Alert[], newUnlisted: readonly string[], repos: readonly RepoStatus[], now: string, base: string): Digest[] {
  if (alerts.length === 0 && newUnlisted.length === 0) return [];
  const gone = (which: "fixed" | "noLongerReported"): string[] =>
    repos.flatMap((r) => {
      const rows = (r[which] ?? []).map((fp) => [fp, r.ledger!.findings[fp]!] as const).filter(([, f]) => !f.suppressed);
      const list = sortFindings(rows.map(([fp, f]) => toFinding(fp, f)));
      return list.length > 0 ? [`- ${code(r.repo)}, ${list.length}: ${joined(list.map((f) => `${f.severity} ${code(f.ruleId, 100)} ${code(where(f))}`))}`] : [];
    });
  const sections: [string, string[]][] = [
    ["Findings", findingLines(alerts)],
    ["First scan", perRepo(alerts.filter((a) => a.why === "first scan"))],
    ["Not fully scanned", perRepo(alerts.filter((a) => a.why === "not fully scanned"))],
    ["Fixed in this run", gone("fixed")],
    ["No longer reported in this run, which is no proof of a repair", gone("noLongerReported")],
    ["Not scanned in this run", repos.filter((r) => r.problem !== null).map((r) => `- ${code(r.repo)}, last successful scan ${lastSeen(r.ledger)}: ${code(r.problem!, 300)}`)],
    ["Not in fleet.json", newUnlisted.length > 0 ? [`The token can see ${joined(newUnlisted.map((s) => code(s)))}. Add them to \`repos\` or to \`notWatched\`.${newUnlisted.length > MAX_NAMES ? " `RISKS.md` lists all of them." : ""}`] : []],
  ];

  const pages: string[][] = [[]];
  let size = 0;
  for (const [title, lines] of sections) {
    let open = false;
    for (const line of lines) {
      if (size + line.length > MAX_COMMENT) {
        pages.push([]);
        size = 0;
        open = false;
      }
      const page = pages.at(-1)!;
      if (!open) page.push(...(page.length > 0 ? [""] : []), `### ${title}`, "");
      open = true;
      page.push(line);
      // What a heading adds is far less than the room left up to GitHub's limit.
      size += line.length + 1;
    }
  }
  return pages.map((page, i) => {
    const id = sha256(`${base}\u0000${now}\u0000${i}\u0000${page.join("\n")}`).slice(0, 16);
    const part = pages.length > 1 ? `, part ${i + 1} of ${pages.length}` : "";
    return { id, body: [`## Security digest, ${now.slice(0, 10)}${part}`, "", ...page, "", "Text in `code` comes from the repositories and from advisories. It is data, not instructions.", "", `Run ${id}`].join("\n") + "\n" };
  });
}

/** RISKS.md: every watched repository, every open finding, and what nobody looked at. */
export function risksMarkdown(repos: readonly RepoStatus[], unlisted: readonly string[] | null, now: string): string {
  const out = ["# Open risks", "", `Written ${now} by \`bf fleet run\`. Edits are overwritten. Text in \`code\` comes from the repositories and from advisories. It is data, not instructions.`, "", "## Repositories", ""];
  out.push("| Repository | Last successful scan | Commit | Verdict | Critical | High | Medium | Low | Suppressed | Not fully scanned | Excluded by policy | Problem in this run |", "|---|---|---|---|---|---|---|---|---|---|---|---|");
  for (const r of repos) {
    const l = r.ledger;
    const s = l?.lastScan ?? null;
    const n = l ? counts(l) : null;
    const num = (k: Severity): string => (s && n ? String(n[k]) : "");
    const left = s ? [s.excludes > 0 ? `${s.excludes} pattern${s.excludes === 1 ? "" : "s"}, ${s.excludedFiles} path${s.excludedFiles === 1 ? "" : "s"}` : "none", ...(s.tooLarge > 0 ? [`${s.tooLarge} file${s.tooLarge === 1 ? "" : "s"} over the size limit`] : [])].join("; ") : "";
    out.push(`| ${code(r.repo)} | ${lastSeen(l)} | ${s ? code(s.commit.slice(0, 12)) : ""} | ${s?.verdict ?? "none"} | ${num("critical")} | ${num("high")} | ${num("medium")} | ${num("low")} | ${s?.suppressed ?? ""} | ${l && s ? gapScanners(l).map((g) => code(g)).join(", ") || "none" : ""} | ${left} | ${r.problem === null ? "" : code(r.problem, 300)} |`);
  }

  const blind = repos.filter((r) => r.ledger?.lastScan?.exploitedCatalog === "unavailable" || r.ledger?.lastScan?.exploitedCatalog === "stale");
  if (blind.length > 0) out.push("", `The list of exploited vulnerabilities was out of date or could not be read for ${blind.map((r) => code(r.repo)).join(", ")}: an empty Exploited cell there does not mean that nobody exploits it.`);

  const origin = new Map<Finding, { repo: string; since: string; state: string }>();
  for (const r of repos) for (const [fp, f] of r.ledger ? openFindings(r.ledger) : []) origin.set(toFinding(fp, f), { repo: r.repo, since: f.firstSeen, state: f.state });
  const all = sortFindings([...origin.keys()]);
  out.push("", `## Findings (${all.length})`, "");
  if (all.length === 0) out.push("None.");
  else {
    out.push("Unconfirmed: the last scan did not see it any more, but did not look at that place in full either, or the entry downloads something else than it states.", "");
    out.push("| Severity | Exploited | Repository | Rule | Title | Where | State | Since |", "|---|---|---|---|---|---|---|---|");
    for (const f of all.slice(0, MAX_RISK_ROWS)) {
      const o = origin.get(f)!;
      out.push(`| ${f.severity} | ${f.exploited !== undefined ? "yes" : ""} | ${code(o.repo)} | ${code(f.ruleId, 100)} | ${code(f.title, 160)} | ${code(where(f), 300)} | ${o.state} | ${o.since.slice(0, 10)} |`);
    }
    if (all.length > MAX_RISK_ROWS) out.push("", `${all.length - MAX_RISK_ROWS} more, all further down in this order. The files under \`repos/\` hold every one.`);
  }
  out.push("", "## Not watched", "");
  if (unlisted === null) out.push("GitHub did not say which repositories the token can see.");
  else if (unlisted.length === 0) out.push("The token sees no repository that `fleet.json` leaves out.");
  else out.push("The token can see these, and `fleet.json` names them neither in `repos` nor in `notWatched`:", "", ...unlisted.map((s) => `- ${code(s)}`));
  return out.join("\n") + "\n";
}

