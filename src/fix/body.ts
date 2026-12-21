// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// Commit messages and pull request text. Names, versions and ids are
// validated before they get here; free text from advisories and the
// repository goes into code spans, where mentions, links and HTML are inert.

import { mdCell } from "../harness/util.js";
import { compareSemver } from "../sca/version.js";
import { sameLine } from "../sca/version.js";
import type { FixGroupResult, VersionMove } from "./types.js";

function code(s: string, max = 160): string {
  return "`" + (mdCell(s, max).replace(/\\\|/g, "/").replace(/\\+$/, "").trim() || " ") + "`";
}

const ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,79}$/;

function advisoryLink(id: string): string {
  if (!ID.test(id)) return code(id);
  const url = id.startsWith("GHSA-") ? `https://github.com/advisories/${id}` : `https://osv.dev/vulnerability/${encodeURIComponent(id)}`;
  return `[${id}](${url})`;
}

/** The versions one affected copy became: those on its new release line, or everything installed when there is none. */
function became(g: FixGroupResult, m: VersionMove): string[] {
  const now = g.versionsAfter?.[m.manifest] ?? [];
  const line = now.filter((v) => m.target !== undefined && sameLine(v, m.target));
  return line.length > 0 ? line : now;
}

/** The versions the affected copies are at now; the planned ones while nothing is installed yet. */
export function newVersions(g: FixGroupResult): string {
  const now = new Set(g.moves.flatMap((m) => became(g, m)));
  const planned = g.moves.map((m) => m.target).filter((t): t is string => t !== undefined);
  return [...(now.size > 0 ? now : new Set(planned))].sort(compareSemver).join(", ");
}

/**
 * A path for a commit message, where nothing is inert: GitHub acts on
 * mentions, "Closes #1" and trailers. Everything outside plain path
 * characters is percent-encoded, spaces and line breaks included.
 */
export function messagePath(p: string): string {
  return p.split("/").map((s) => encodeURIComponent(Buffer.from(s).toString("utf8")).replace(/[!'()*~]/g, (c) => "%" + c.charCodeAt(0).toString(16).toUpperCase())).join("/");
}

export function commitMessage(g: FixGroupResult): string {
  const ids = [...new Set(g.advisories.map((a) => a.id))].filter((i) => ID.test(i));
  const lines = [`Update ${g.package} to ${newVersions(g)}`, "", `Fixes ${ids.join(", ")}.`, ""];
  for (const m of g.moves) lines.push(`${messagePath(m.manifest)}: ${m.from} to ${became(g, m).join(", ") || "removed"}`);
  return lines.join("\n") + "\n";
}

export function pullRequestTitle(g: FixGroupResult): string {
  const n = new Set(g.advisories.map((a) => a.id)).size;
  return `Update ${g.package} to ${newVersions(g)} (${n} ${n === 1 ? "advisory" : "advisories"})`.slice(0, 200);
}

export function pullRequestBody(g: FixGroupResult, baseCommit: string): string {
  const out: string[] = [];
  out.push(`Updates ${code(g.package)} to clear ${g.advisories.length === 1 ? "one known advisory" : "the known advisories below"}.`, "");
  out.push("## Versions", "");
  for (const m of g.moves) out.push(`- ${code(m.manifest)}: ${code(m.from)} to ${became(g, m).map((v) => code(v)).join(", ") || "removed"}`);
  out.push("", "## Advisories", "");
  for (const a of g.advisories) out.push(`- ${advisoryLink(a.id)} (${a.severity}): ${code(a.title)}`);
  out.push("", "## Changes", "");
  for (const e of g.edits) out.push(`- ${code(e.file)}, ${code(e.at)}: ${e.from === null ? "added" : code(e.from) + " to"} ${code(e.to)}`);
  out.push(`- Files: ${g.filesChanged.map((f) => code(f)).join(", ")}`);
  const added = g.lockfileAdded ?? [];
  const removed = g.lockfileRemoved ?? [];
  if (added.length > 0) out.push(`- Other packages added to the lockfile (${added.length}): ${added.slice(0, 30).map((p) => code(p)).join(", ")}${added.length > 30 ? ", ..." : ""}`);
  if (removed.length > 0) out.push(`- Other packages removed from the lockfile (${removed.length}): ${removed.slice(0, 30).map((p) => code(p)).join(", ")}${removed.length > 30 ? ", ..." : ""}`);
  out.push("", "## Verification", "");
  const v = g.verification;
  if (v) {
    out.push(`- Re-scan against the baseline taken at ${code(baseCommit)}: **${v.verdict}**`);
    out.push(`- Evidence sha256: ${code(v.evidenceSha256)}`);
    for (const r of v.reasons) out.push(`- ${code(r, 300)}`);
  }
  out.push("", "## Not checked", "");
  if (g.testsRun) out.push("- The repository's verify commands passed. Behaviour they do not cover was not checked.");
  else out.push("- No tests were run. Run the test suite before merging.");
  out.push("- The changelog between the old and new versions was not read.");
  out.push("- Lifecycle scripts were off while the lockfile was updated.");
  for (const n of g.notes) out.push(`- ${code(n, 300)}`);
  return out.join("\n") + "\n";
}
