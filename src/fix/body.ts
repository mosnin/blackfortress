// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// Commit messages and pull request text. Names, versions and ids are
// validated before they get here; free text from advisories and the
// repository goes into code spans, where mentions, links and HTML are inert.

import { mdCell } from "../harness/util.js";
import { compareSemver, parseSemver, sameLine } from "../sca/version.js";
import { pushedLine } from "./github.js";
import { cleared as isCleared, type FixGroupResult, type FixMember, type VersionMove } from "./types.js";

function code(s: string, max = 160): string {
  return "`" + (mdCell(s, max).replace(/\\\|/g, "/").replace(/\\+$/, "").trim() || " ") + "`";
}

const ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,79}$/;

function advisoryLink(id: string): string {
  if (!ID.test(id) || id.startsWith("BF-")) return code(id);
  const url = id.startsWith("GHSA-") ? `https://github.com/advisories/${id}` : `https://osv.dev/vulnerability/${encodeURIComponent(id)}`;
  return `[${id}](${url})`;
}

/** The versions one affected copy became: those on its new release line, or everything installed when there is none. */
type Moved = Pick<FixMember, "moves" | "versionsAfter">;

function became(g: Moved, m: VersionMove): string[] {
  if (m.to !== undefined) return m.to;
  const now = g.versionsAfter?.[m.manifest] ?? [];
  const line = now.filter((v) => m.target !== undefined && sameLine(v, m.target));
  return line.length > 0 ? line : now;
}

/** The versions the affected copies are at now; the planned ones while nothing is installed yet. Empty when they are gone. */
export function newVersions(g: Moved): string {
  const now = new Set(g.moves.flatMap((m) => became(g, m)));
  const planned = g.moves.map((m) => m.target).filter((t): t is string => t !== undefined);
  return [...(now.size > 0 || g.moves.some((m) => m.to !== undefined) ? now : new Set(planned))].sort(compareSemver).join(", ");
}

/**
 * A path for a commit message, where nothing is inert: GitHub acts on
 * mentions, "Closes #1" and trailers. Everything outside plain path
 * characters is percent-encoded, spaces and line breaks included.
 */
export function messagePath(p: string): string {
  return p.split("/").map((s) => encodeURIComponent(Buffer.from(s).toString("utf8")).replace(/[!'()*~]/g, (c) => "%" + c.charCodeAt(0).toString(16).toUpperCase())).join("/");
}

/** A minor version step of this size or more is pointed out, like a new release line. */
const LARGE_MINOR_STEP = 10;

/** Version moves that deserve a look at the changelog, as "4.1.0 to 4.30.0". */
export function largeJumps(g: Moved): string[] {
  const out = new Set<string>();
  for (const m of g.moves) {
    const from = parseSemver(m.from);
    for (const v of became(g, m)) {
      const to = parseSemver(v);
      if (from && to && (!sameLine(m.from, v) || to.minor - from.minor >= LARGE_MINOR_STEP)) out.add(`${m.from} to ${v}`);
    }
  }
  return [...out];
}

const fixedMembers = (g: FixGroupResult): FixMember[] => (g.members ?? []).filter((m) => isCleared(m) || m.status === "proposed-unverified");
/** Selected packages the branch does not fix. */
const leftMembers = (g: FixGroupResult): FixMember[] => [...(g.members ?? []).filter((m) => !fixedMembers(g).includes(m)), ...(g.notAttempted ?? [])];
/** The advisories that are gone from the lockfile. One advisory can be about several packages, and one of those may still be open. */
function clearedIds(g: FixGroupResult): string[] {
  const left = new Set(leftMembers(g).flatMap((m) => m.advisories.map((a) => a.id)));
  return [...new Set(fixedMembers(g).flatMap((m) => m.advisories.map((a) => a.id)))].filter((id) => !left.has(id));
}
/** "Fixes" only for a package that is still installed, in a version nobody reports. */
const idLines = (ms: readonly Pick<FixMember, "advisories" | "versionsAfter">[], shown: (id: string) => boolean = () => true): string[] => {
  const ids = (list: typeof ms): string[] => [...new Set(list.flatMap((m) => m.advisories.map((a) => a.id)))].filter((i) => ID.test(i) && shown(i)).sort();
  const left = (m: (typeof ms)[number]): boolean => m.versionsAfter !== undefined && Object.values(m.versionsAfter).every((v) => v.length === 0);
  const gone = ids(ms.filter(left));
  const fixed = ids(ms.filter((m) => !left(m))).filter((i) => !gone.includes(i));
  return [...(fixed.length > 0 ? [`Fixes ${fixed.join(", ")}.`] : []), ...(gone.length > 0 ? [`No longer reported: ${gone.join(", ")}.`] : [])];
};
const count = (n: number, one: string, many: string): string => `${n} ${n === 1 ? one : many}`;

function groupCommitMessage(g: FixGroupResult): string {
  const done = fixedMembers(g);
  const lines = [`Update ${count(done.length, "package", "packages")} in ${messagePath(g.package)}`, ""];
  const clear = clearedIds(g);
  const ids = idLines(done, (i) => clear.includes(i));
  if (ids.length > 0) lines.push(...ids, "");
  const head = lines.length;
  for (const m of done) for (const v of m.moves) lines.push(`${m.package}: ${v.from} to ${became(m, v).join(", ") || "removed"}`);
  return [...lines.slice(0, head), ...new Set(lines.slice(head))].join("\n") + "\n";
}

const headline = (g: FixGroupResult): string => (newVersions(g) === "" ? `Remove vulnerable ${g.package}` : `Update ${g.package} to ${newVersions(g)}`);

export function commitMessage(g: FixGroupResult): string {
  if (g.members) return groupCommitMessage(g);
  const lines = [headline(g), "", ...idLines([g]), ""];
  for (const m of g.moves) lines.push(`${messagePath(m.manifest)}: ${m.from} to ${became(g, m).join(", ") || "removed"}`);
  return lines.join("\n") + "\n";
}

export function pullRequestTitle(g: FixGroupResult): string {
  if (g.members) {
    const done = fixedMembers(g);
    const cleared = clearedIds(g).length;
    return `Update ${count(done.length, "package", "packages")} in ${mdCell(g.package, 80)}${cleared > 0 ? ` (${count(cleared, "advisory", "advisories")})` : ""}`.slice(0, 200);
  }
  const n = new Set(g.advisories.map((a) => a.id)).size;
  return `${headline(g)} (${n} ${n === 1 ? "advisory" : "advisories"})`.slice(0, 200);
}

/** GitHub refuses bodies over 65536 characters. */
const MAX_BODY = 60_000;

function changes(g: FixGroupResult): string[] {
  const out = ["", "## Changes", ""];
  for (const e of g.edits.slice(0, 100)) out.push(`- ${code(e.file)}, ${code(e.at)}: ${e.from === null ? "added" : code(e.from) + " to"} ${code(e.to)}`);
  if (g.edits.length > 100) out.push(`- ${g.edits.length - 100} more edits`);
  out.push(`- Files: ${g.filesChanged.map((f) => code(f)).join(", ")}`);
  const added = g.lockfileAdded ?? [];
  const removed = g.lockfileRemoved ?? [];
  if (added.length > 0) out.push(`- Other packages added to the lockfile (${added.length}): ${added.slice(0, 30).map((p) => code(p)).join(", ")}${added.length > 30 ? ", ..." : ""}`);
  if (removed.length > 0) out.push(`- Other packages removed from the lockfile (${removed.length}): ${removed.slice(0, 30).map((p) => code(p)).join(", ")}${removed.length > 30 ? ", ..." : ""}`);
  return out;
}

function verification(g: FixGroupResult, baseCommit: string, asked?: string): string[] {
  const out = ["", "## Verification", ""];
  const v = g.verification;
  if (v) {
    out.push(`- Re-scan against the baseline taken at ${code(baseCommit)}: **${v.verdict}**`);
    out.push(`- Evidence sha256: ${code(v.evidenceSha256)}`);
    for (const r of v.reasons) out.push(`- ${code(r, 300)}`);
  }
  // Read back by a later run, which replaces this pull request only while it holds this commit.
  if (g.commit !== undefined) out.push(pushedLine({ commit: g.commit, base: baseCommit, ...(asked === undefined ? {} : { asked }) }));
  out.push("", "## Not checked", "");
  if (g.testsRun) out.push("- The repository's verify commands passed. Behaviour they do not cover was not checked.");
  else out.push("- No tests were run. Run the test suite before merging.");
  out.push("- The changelog between the old and new versions was not read.");
  out.push("- Lifecycle scripts were off while the lockfile was updated.");
  for (const n of g.notes) out.push(`- ${code(n, 300)}`);
  return out;
}

/** `asked`: what the options of a grouped fix hash to. */
export function pullRequestBody(g: FixGroupResult, baseCommit: string, asked?: string): string {
  if (g.members) return groupBody(g, baseCommit, asked);
  const out: string[] = [];
  out.push(`Updates ${code(g.package)} to clear ${g.advisories.length === 1 ? "one known advisory" : "the known advisories below"}.`, "");
  out.push("## Versions", "");
  for (const m of g.moves) out.push(`- ${code(m.manifest)}: ${code(m.from)} to ${became(g, m).map((v) => code(v)).join(", ") || "removed"}`);
  out.push("", "## Advisories", "");
  for (const a of g.advisories) out.push(`- ${advisoryLink(a.id)} (${a.severity}): ${code(a.title)}`);
  out.push(...changes(g), ...verification(g, baseCommit));
  return out.join("\n") + "\n";
}

function groupBody(g: FixGroupResult, baseCommit: string, asked?: string): string {
  const all = g.members ?? [];
  const done = fixedMembers(g);
  const malware = all.filter((m) => m.reasonCode === "malicious");
  const open = leftMembers(g).filter((m) => !malware.includes(m));
  const cleared = clearedIds(g);
  const top: string[] = [];
  top.push(g.testsRun ? "The repository's verify commands passed on this branch." : "**Tests not run.** This shows that the advisories are gone, not that the software still works. Run the test suite before merging.", "");
  if (malware.length > 0) {
    top.push("## Known malware, not handled here", "");
    for (const m of malware) top.push(`- ${code(m.package)}: ${code(m.reasons.join("; "), 500)}`);
    top.push("");
  }
  top.push(`Updates ${count(done.length, "package", "packages")} in ${code(g.package)} and clears ${cleared.length === 0 ? "no advisory completely" : count(cleared.length, "known advisory", "known advisories")}.`, "");
  const jumps = done.map((m) => ({ m, list: largeJumps(m) })).filter((j) => j.list.length > 0);
  if (jumps.length > 0) {
    top.push("## Large version jumps", "", "Read the changelogs of these first.", "");
    for (const j of jumps) top.push(`- ${code(j.m.package)}: ${j.list.map((l) => code(l)).join(", ")}`);
    top.push("");
  }
  top.push("## Packages", "");
  for (const m of done) top.push(`- ${code(m.package)} (${m.severity}): ${[...new Set(m.moves.map((v) => `${code(v.from)} to ${became(m, v).map((x) => code(x)).join(", ") || "removed"}`))].join("; ")}${m.notes.map((n) => `, ${code(n, 300)}`).join("")}`);
  if (open.length > 0) {
    top.push("", "## Still open", "");
    for (const m of open.slice(0, 50)) top.push(`- ${code(m.package)} (${m.severity}), ${m.advisories.slice(0, 10).map((a) => advisoryLink(a.id)).join(", ")}: ${code(m.reasons.join("; ") || m.status, 300)}`);
    if (open.length > 50) top.push(`- ${open.length - 50} more, listed in the report`);
  }
  const end = [...changes(g), ...verification(g, baseCommit, asked)];
  const list = done.flatMap((m) => m.advisories.map((a) => `- ${code(m.package)}, ${advisoryLink(a.id)} (${a.severity}): ${code(a.title)}${cleared.includes(a.id) ? "" : ", still open in another package"}`));
  // The advisory list is what grows without bound, so it is what gives way.
  let room = MAX_BODY - [...top, ...end].join("\n").length;
  const shown = list.filter((l) => (room -= l.length + 1) > 0);
  if (shown.length < list.length) shown.push(`- ${list.length - shown.length} more, listed in the report`);
  return [...top, "", "## Advisories", "", ...shown, ...end].join("\n") + "\n";
}
