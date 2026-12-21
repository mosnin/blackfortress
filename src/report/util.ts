// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// Small helpers shared by the report writers. Pure functions only.

import type { AffectedVersion, Finding, Severity } from "../model.js";
import { SEVERITY_ORDER, affectedVersions } from "../model.js";

export const TOOL_DISPLAY_NAME = "BlackFortress";
export const TOOL_INFORMATION_URI = "https://github.com/mosnin/blackfortress";

/** Fallback numeric severity used when a finding carries no CVSS score. */
export const SEVERITY_SCORE: Record<Severity, number> = {
  critical: 9.5,
  high: 8.0,
  medium: 5.5,
  low: 3.0,
  info: 0,
};

/** Numeric severity for a finding: its CVSS base score when valid, else the severity mapping. */
export function numericSeverity(f: Finding): number {
  const s = f.cvss?.score;
  if (typeof s === "number" && Number.isFinite(s) && s >= 0 && s <= 10) return s;
  return SEVERITY_SCORE[f.severity];
}

/** Sorts most severe first, then by rule id and location for stable output. */
export function compareFindings(a: Finding, b: Finding): number {
  const d = SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity];
  if (d !== 0) return d;
  const r = a.ruleId.localeCompare(b.ruleId);
  if (r !== 0) return r;
  const pa = findingPath(a);
  const pb = findingPath(b);
  if (pa !== pb) return pa < pb ? -1 : 1;
  return a.fingerprint < b.fingerprint ? -1 : a.fingerprint > b.fingerprint ? 1 : 0;
}

/** The file a finding points at: its location, else the manifest of its package. */
export function findingPath(f: Finding): string {
  return f.location?.path ?? f.package?.manifest ?? "";
}

/**
 * Turns a path into a relative POSIX path with no leading "./" or "/", no
 * drive letter and no ".." segments. Returns "" when nothing usable remains.
 */
export function toRelativePosix(path: string, root?: string): string {
  let p = path.replace(/\\/g, "/");
  if (root) {
    const r = root.replace(/\\/g, "/").replace(/\/+$/, "");
    if (r && (p === r || p.startsWith(r + "/"))) p = p.slice(r.length);
  }
  p = p.replace(/^[A-Za-z]:/, "").replace(/^file:\/*/i, "");
  const parts = p.split("/").filter((s) => s !== "" && s !== "." && s !== "..");
  return parts.join("/");
}

/** Percent-encodes each segment of a relative path so it is a valid URI reference. */
export function encodeRelativeUri(path: string): string {
  return path
    .split("/")
    .map((seg) => encodeURIComponent(seg))
    .join("/");
}

/** Extracts numeric CWE ids from strings such as "CWE-79", "cwe-79: XSS" or "79". */
export function cweNumbers(values: readonly string[] | undefined): number[] {
  const out = new Set<number>();
  for (const v of values ?? []) {
    const m = /^\s*(?:CWE-)?(\d{1,5})\b/i.exec(v);
    if (m && m[1]) out.add(Number(m[1]));
  }
  return [...out].sort((a, b) => a - b);
}

/** Truncates to at most max characters, adding "..." when cut. */
export function truncate(text: string, max: number): string {
  if (text.length <= max) return text;
  if (max <= 3) return text.slice(0, max);
  return text.slice(0, max - 3) + "...";
}

/** C0 and C1 control characters (except tab and newline) and bidi overrides: terminal and display injection. */
const CONTROL_CHARS = /[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u200e\u200f\u202a-\u202e\u2066-\u2069]/g;

/** Replaces control characters (escape sequences, bidi overrides) with "?". Tabs and newlines are kept. */
export function stripControl(text: string): string {
  return text.replace(CONTROL_CHARS, "?");
}

/** Collapses whitespace runs, including newlines, to single spaces, and neutralizes control characters. */
export function oneLine(text: string): string {
  return stripControl(text.replace(/\s+/g, " ")).trim();
}

/** "name@1.1.12, 5.0.4": the package with every installed version the finding covers. */
export function packageLabel(f: Finding): string | undefined {
  if (!f.package) return undefined;
  return `${f.package.name}@${affectedVersions(f.package).map((v) => v.version).join(", ")}`;
}

/** The covered versions when there is more than one, else an empty list: one version needs no breakdown. */
export function severalVersions(f: Finding): AffectedVersion[] {
  const versions = f.package ? affectedVersions(f.package) : [];
  return versions.length > 1 ? versions : [];
}
