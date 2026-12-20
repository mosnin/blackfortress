// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// Inline suppression: a line containing `bf-ignore` followed by one or more
// rule ids (comma separated) suppresses those rules on that line and on the
// line directly below it. Text after the ids is the reason.

const IGNORE_RE = /bf-ignore[:\s]+([A-Z][A-Z0-9_-]*(?:\s*,\s*[A-Z][A-Z0-9_-]*)*)(?:[\s:,-]+(.*))?/;
const DEFAULT_REASON = "suppressed inline with bf-ignore";

export interface InlineIgnore {
  ruleIds: string[];
  reason: string;
}

/** Parses a `bf-ignore` directive on one line, or returns null. */
export function parseInlineIgnore(line: string): InlineIgnore | null {
  const m = IGNORE_RE.exec(line);
  if (!m) return null;
  const ruleIds = (m[1] ?? "").split(",").map((s) => s.trim()).filter(Boolean);
  if (ruleIds.length === 0) return null;
  return { ruleIds, reason: cleanReason(m[2] ?? "") };
}

function cleanReason(text: string): string {
  const r = text
    .replace(/\s*(?:\*\/|-->|%>|\?>)\s*$/, "")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, 200);
  return r.length >= 3 ? r : DEFAULT_REASON;
}

/**
 * Returns the reason if `ruleId` is suppressed for the line at `index`
 * (0-based) by a directive on that line or the one above it.
 */
export function inlineSuppression(lines: readonly string[], index: number, ruleId: string): string | null {
  for (const i of [index, index - 1]) {
    const line = lines[i];
    if (line === undefined || !line.includes("bf-ignore")) continue;
    const d = parseInlineIgnore(line);
    if (d && d.ruleIds.includes(ruleId)) return d.reason;
  }
  return null;
}
