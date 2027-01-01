// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// Human-readable Markdown report. All text that comes from scanned files,
// advisories or external tools is escaped so it cannot inject markup, links
// or HTML into a rendered pull request comment.

import type { Finding, FindingKind, ScanResult, Severity } from "../model.js";
import { catalogText, compareFindings, exploitedText, findingPath, oneLine, packageLabel, severalVersions, toRelativePosix, truncate } from "./util.js";

export interface MarkdownOptions {
  /** Maximum active findings listed in detail. Default 50. */
  maxFindings?: number;
  /** Report title. Default "BlackFortress scan report". */
  title?: string;
}

/** Further locations listed per finding before the rest are only counted. */
const MAX_PLACES = 20;
const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];
const KIND_ORDER: FindingKind[] = ["dependency", "secret", "code", "config", "license", "policy"];
const KIND_HEADING: Record<FindingKind, string> = {
  dependency: "Vulnerable dependencies",
  secret: "Exposed secrets",
  code: "Code issues",
  config: "Configuration issues",
  license: "License issues",
  policy: "Policy issues",
};

/** Escapes untrusted text for inline Markdown: no HTML, no emphasis, links or table breaks. */
export function escapeMarkdown(text: string): string {
  return oneLine(text)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/([\\`*_{}[\]()#+!|~])/g, "\\$1");
}

/** Inline code span that cannot be broken out of. */
function code(text: string): string {
  const t = oneLine(text).replace(/`/g, "'");
  return "`" + (t || " ") + "`";
}

function verdictLine(r: ScanResult): string {
  const word = r.verdict.toUpperCase();
  const why =
    r.verdict === "fail"
      ? `at least one active finding at or above ${r.failOn}`
      : r.verdict === "hold"
        ? "coverage was incomplete, so a clean result proves nothing"
        : `every attempted scanner completed and nothing is at or above ${r.failOn}`;
  return `**Verdict: ${word}** (${why})`;
}

function coverageTable(r: ScanResult): string[] {
  const lines = ["| Scanner | Status | Files | Duration | Detail |", "|---|---|---|---|---|"];
  for (const c of r.coverage) {
    lines.push(
      `| ${escapeMarkdown(c.scanner)} | ${c.status} | ${c.filesExamined ?? ""} | ${c.durationMs !== undefined ? `${c.durationMs} ms` : ""} | ${escapeMarkdown(truncate(c.detail ?? "", 1200))} |`,
    );
  }
  if (r.coverage.length === 0) lines.push("| (none) | | | | |");
  const uncompared = r.coverage.flatMap((c) => c.notCompared ?? []);
  if (uncompared.length > 0) {
    const named = uncompared.slice(0, MAX_PLACES).map((p) => `${code(p.name)} in ${code(p.path)} from ${code(truncate(p.from, 200))}`);
    lines.push("", `No advisory is compared with these packages, so nothing is known about them: ${named.join(", ")}${uncompared.length > named.length ? ` and ${uncompared.length - named.length} more` : ""}.`);
  }
  return lines;
}

function severityTable(active: Finding[], suppressed: Finding[]): string[] {
  const lines = ["| Severity | Active | Suppressed |", "|---|---|---|"];
  for (const s of SEVERITIES) {
    lines.push(`| ${s} | ${active.filter((f) => f.severity === s).length} | ${suppressed.filter((f) => f.severity === s).length} |`);
  }
  return lines;
}

function locationText(f: Finding, root: string): string {
  const p = toRelativePosix(findingPath(f), root);
  if (!p) return "";
  const line = f.location?.startLine;
  return line ? `${p}:${line}` : p;
}

function findingBlock(f: Finding, root: string): string[] {
  const out: string[] = [];
  const loc = locationText(f, root);
  const label = packageLabel(f);
  const pkg = label ? ` in ${code(label)}` : "";
  out.push(`- **${f.severity.toUpperCase()}** ${code(f.ruleId)} ${escapeMarkdown(truncate(f.title, 200))}${pkg}${loc ? ` at ${code(loc)}` : ""}`);
  const exploited = exploitedText(f);
  if (exploited) out.push(`  - Known exploited: ${escapeMarkdown(exploited)}`);
  if (f.exposure?.scope === "dev") out.push("  - Development only, according to the lockfile");
  for (const v of severalVersions(f)) {
    const how = [v.direct === true ? "direct" : v.direct === false ? "transitive" : "", v.path ? `via ${code(truncate(v.path, 200))}` : ""].filter(Boolean).join(", ");
    out.push(`  - Installed ${code(v.version)}${how ? ` (${how})` : ""}: ${v.targetVersion ? `fixed in ${code(v.targetVersion)}` : "no fixed version published"}`);
  }
  if (f.otherLocations?.length) {
    const places = f.otherLocations.map((l) => code(toRelativePosix(l.path, root) + (l.startLine ? `:${l.startLine}` : "")));
    out.push(`  - Also at ${places.slice(0, MAX_PLACES).join(", ")}${places.length > MAX_PLACES ? ` and ${places.length - MAX_PLACES} more` : ""}`);
  }
  if (f.fix) {
    out.push(`  - Fix: ${escapeMarkdown(truncate(f.fix.summary, 600))}${f.fix.targetVersion ? ` (target ${code(f.fix.targetVersion)})` : ""}`);
    const cmds = (f.fix.commands ?? []).map((c) => oneLine(c)).filter(Boolean);
    if (cmds.length) {
      out.push("", "    ```sh", ...cmds.map((c) => "    " + c.replace(/```/g, "'''")), "    ```", "");
    }
  }
  return out;
}

/** Renders a scan result as a Markdown report. */
export function toMarkdown(r: ScanResult, opts: MarkdownOptions = {}): string {
  const max = Math.max(0, opts.maxFindings ?? 50);
  const root = r.inputs.root;
  const active = r.findings.filter((f) => !f.suppressed).sort(compareFindings);
  const suppressed = r.findings.filter((f) => f.suppressed).sort(compareFindings);
  const lines: string[] = [];
  lines.push(`# ${escapeMarkdown(opts.title ?? "BlackFortress scan report")}`, "");
  lines.push(verdictLine(r), "");
  lines.push(
    `Scanned ${r.inputs.filesExamined} files and ${r.inputs.packages} packages (advisories: ${r.inputs.advisorySource}). ` +
      `${active.length} active, ${suppressed.length} suppressed. Fail threshold: ${r.failOn}.`,
    "",
  );
  const catalog = catalogText(r.inputs.prioritization?.exploited);
  if (catalog) lines.push(escapeMarkdown(catalog), "");
  const ns = r.inputs.notScanned;
  if (ns) {
    const parts = [
      ns.skipDirs ? `${ns.skipDirs} skipped directories (node_modules, vendor, dist, build, ...; git-tracked files there are still checked for secrets, and git-tracked lockfiles for vulnerable packages)` : "",
      ns.excluded ? `${ns.excluded} paths excluded by policy` : "",
      ns.gitignored ? `${ns.gitignored} gitignored files` : "",
      ns.tooLarge ? `${ns.tooLarge} files over the size limit` : "",
      ns.binary ? `${ns.binary} binary files` : "",
      ns.symlinks ? `${ns.symlinks} symlinks` : "",
    ].filter(Boolean);
    if (parts.length) lines.push(`Not scanned: ${parts.join(", ")}.`, "");
  }
  const notRun = r.coverage.filter((c) => c.status === "skipped" && (c.detail === "disabled by policy" || c.detail === "not selected")).map((c) => `${c.scanner} (${c.detail})`);
  if (notRun.length) lines.push(`Scanners not run: ${escapeMarkdown(notRun.join(", "))}.`, "");
  lines.push("## Coverage", "", ...coverageTable(r), "");
  lines.push("## Findings by severity", "", ...severityTable(active, suppressed), "");

  lines.push("## Top findings", "");
  if (active.length === 0) {
    lines.push("No active findings.", "");
  } else {
    const shown = active.slice(0, max);
    for (const kind of KIND_ORDER) {
      const group = shown.filter((f) => f.kind === kind);
      if (group.length === 0) continue;
      lines.push(`### ${KIND_HEADING[kind]} (${active.filter((f) => f.kind === kind).length})`, "");
      for (const f of group) lines.push(...findingBlock(f, root));
      lines.push("");
    }
    if (active.length > shown.length) lines.push(`${active.length - shown.length} more active findings not shown.`, "");
  }

  if (suppressed.length) {
    lines.push("## Suppressed", "", "| Severity | Rule | Location | Reason | Owner | Expires |", "|---|---|---|---|---|---|");
    for (const f of suppressed) {
      const s = f.suppressed!;
      lines.push(
        `| ${f.severity} | ${code(f.ruleId)} | ${escapeMarkdown(locationText(f, root))} | ${escapeMarkdown(truncate(s.reason, 200))} | ${escapeMarkdown(s.owner ?? "")} | ${escapeMarkdown(s.expires ?? (s.by === "inline" ? "inline" : ""))} |`,
      );
    }
    lines.push("");
  }

  lines.push("---", "");
  lines.push(`${escapeMarkdown(r.tool.name)} ${escapeMarkdown(r.tool.version)}, schema ${r.schema}, finished ${escapeMarkdown(r.finishedAt)}.`, "");
  lines.push(`- inputSha256: ${code(r.inputs.inputSha256)}`);
  lines.push(`- resultSha256: ${code(r.resultSha256)}`);
  return lines.join("\n") + "\n";
}
