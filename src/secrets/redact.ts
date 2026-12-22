// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// Redaction. A secret value never leaves the scanner: findings carry at most
// a short prefix followed by "****".

export const REDACTION_MARK = "****";

/**
 * Keeps the first 4 characters of the value and replaces the rest with
 * "****". Short values keep proportionally less (a quarter of their length)
 * so that redaction never reveals half of a short secret.
 */
export function redact(value: string): string {
  const keep = Math.min(4, Math.floor(value.length / 4));
  return value.slice(0, keep) + REDACTION_MARK;
}

export interface Span {
  start: number;
  end: number;
}

/** Replaces every span of `line` with the redacted form of its text. Spans may overlap. */
export function redactSpans(line: string, spans: readonly Span[]): string {
  const merged = mergeSpans(spans);
  let out = "";
  let pos = 0;
  for (const s of merged) {
    out += line.slice(pos, s.start) + redact(line.slice(s.start, s.end));
    pos = s.end;
  }
  return out + line.slice(pos);
}

function mergeSpans(spans: readonly Span[]): Span[] {
  const sorted = [...spans].filter((s) => s.end > s.start).sort((a, b) => a.start - b.start);
  const out: Span[] = [];
  for (const s of sorted) {
    const last = out[out.length - 1];
    if (last && s.start <= last.end) last.end = Math.max(last.end, s.end);
    else out.push({ ...s });
  }
  return out;
}
