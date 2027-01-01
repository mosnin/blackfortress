// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// CVSS base scores from vector strings, following the FIRST specifications:
// v3.0 and v3.1 (with the v3.1 Roundup), and v2. CVSS v4.0 scoring depends on
// a published macro-vector lookup table that is not reproduced here, so v4
// vectors are reported as present but unscored and callers fall back to the
// advisory's own severity label.

import { isMaliciousAdvisory } from "./malicious.js";
import type { Severity } from "../model.js";

export interface CvssScore {
  version: "2.0" | "3.0" | "3.1" | "4.0";
  vector: string;
  /** Undefined when the version is recognised but not computed (v4.0). */
  score?: number;
}

function parseMetrics(parts: string[]): Map<string, string> | null {
  const m = new Map<string, string>();
  for (const p of parts) {
    const kv = p.split(":");
    if (kv.length !== 2 || !kv[0] || !kv[1]) return null;
    if (m.has(kv[0])) return null;
    m.set(kv[0], kv[1]);
  }
  return m;
}

/** v3.1 Roundup: the smallest number, to one decimal place, that is equal to or higher than its input. */
export function roundup31(x: number): number {
  const i = Math.round(x * 100000);
  if (i % 10000 === 0) return i / 100000;
  return (Math.floor(i / 10000) + 1) / 10;
}

function roundup30(x: number): number {
  return Math.ceil(x * 10) / 10;
}

const V3 = {
  AV: { N: 0.85, A: 0.62, L: 0.55, P: 0.2 },
  AC: { L: 0.77, H: 0.44 },
  UI: { N: 0.85, R: 0.62 },
  CIA: { H: 0.56, L: 0.22, N: 0 },
} as const;

function pick<T extends Record<string, number>>(table: T, key: string | undefined): number | null {
  if (key === undefined) return null;
  const v = (table as Record<string, number>)[key];
  return v === undefined ? null : v;
}

/** CVSS v3.0 / v3.1 base score, or null when the vector is malformed. */
export function cvss3BaseScore(vector: string): { version: "3.0" | "3.1"; score: number } | null {
  const parts = vector.trim().split("/");
  const head = /^CVSS:(3\.[01])$/.exec(parts[0] ?? "");
  if (!head) return null;
  const version = head[1] as "3.0" | "3.1";
  const m = parseMetrics(parts.slice(1));
  if (!m) return null;
  const scope = m.get("S");
  if (scope !== "U" && scope !== "C") return null;
  const av = pick(V3.AV, m.get("AV"));
  const ac = pick(V3.AC, m.get("AC"));
  const ui = pick(V3.UI, m.get("UI"));
  const c = pick(V3.CIA, m.get("C"));
  const i = pick(V3.CIA, m.get("I"));
  const a = pick(V3.CIA, m.get("A"));
  const prKey = m.get("PR");
  const pr = prKey === "N" ? 0.85 : prKey === "L" ? (scope === "C" ? 0.68 : 0.62) : prKey === "H" ? (scope === "C" ? 0.5 : 0.27) : null;
  if (av === null || ac === null || ui === null || c === null || i === null || a === null || pr === null) return null;
  const iss = 1 - (1 - c) * (1 - i) * (1 - a);
  const impact = scope === "U" ? 6.42 * iss : 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15);
  const exploitability = 8.22 * av * ac * pr * ui;
  const round = version === "3.1" ? roundup31 : roundup30;
  if (impact <= 0) return { version, score: 0 };
  const raw = scope === "U" ? Math.min(impact + exploitability, 10) : Math.min(1.08 * (impact + exploitability), 10);
  return { version, score: round(raw) };
}

const V2 = {
  AV: { L: 0.395, A: 0.646, N: 1.0 },
  AC: { H: 0.35, M: 0.61, L: 0.71 },
  Au: { M: 0.45, S: 0.56, N: 0.704 },
  CIA: { N: 0, P: 0.275, C: 0.66 },
} as const;

/** CVSS v2 base score, or null when the vector is malformed. Accepts an optional "(...)" wrapper or "CVSS:2.0/" prefix. */
export function cvss2BaseScore(vector: string): number | null {
  const v = vector.trim().replace(/^\(|\)$/g, "").replace(/^CVSS:2\.0\//, "");
  const m = parseMetrics(v.split("/"));
  if (!m) return null;
  const av = pick(V2.AV, m.get("AV"));
  const ac = pick(V2.AC, m.get("AC"));
  const au = pick(V2.Au, m.get("Au"));
  const c = pick(V2.CIA, m.get("C"));
  const i = pick(V2.CIA, m.get("I"));
  const a = pick(V2.CIA, m.get("A"));
  if (av === null || ac === null || au === null || c === null || i === null || a === null) return null;
  const impact = 10.41 * (1 - (1 - c) * (1 - i) * (1 - a));
  const exploitability = 20 * av * ac * au;
  const f = impact === 0 ? 0 : 1.176;
  const raw = (0.6 * impact + 0.4 * exploitability - 1.5) * f;
  return Math.round(raw * 10 + 1e-9) / 10;
}

/** Recognises a v4.0 vector (mandatory base metrics present). Never scores it. */
export function isCvss4Vector(vector: string): boolean {
  const parts = vector.trim().split("/");
  if (parts[0] !== "CVSS:4.0") return false;
  const m = parseMetrics(parts.slice(1));
  if (!m) return false;
  return ["AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA"].every((k) => m.has(k));
}

/** Parses any supported vector. */
export function scoreVector(vector: string): CvssScore | null {
  const v = vector.trim();
  if (v.startsWith("CVSS:3.")) {
    const r = cvss3BaseScore(v);
    return r ? { version: r.version, vector: v, score: r.score } : null;
  }
  if (v.startsWith("CVSS:4.0")) return isCvss4Vector(v) ? { version: "4.0", vector: v } : null;
  const s2 = cvss2BaseScore(v);
  return s2 === null ? null : { version: "2.0", vector: v, score: s2 };
}

/** Qualitative rating per the CVSS v3/v4 scale. A 0.0 score maps to info. */
export function severityFromScore(score: number): Severity {
  if (score >= 9) return "critical";
  if (score >= 7) return "high";
  if (score >= 4) return "medium";
  if (score > 0) return "low";
  return "info";
}

/** Maps advisory database labels (GHSA LOW/MODERATE/HIGH/CRITICAL, Ubuntu, RustSec, ...) to a severity. */
export function severityFromLabel(label: unknown): Severity | null {
  if (typeof label !== "string") return null;
  switch (label.trim().toLowerCase()) {
    case "critical":
      return "critical";
    case "high":
    case "important":
      return "high";
    case "moderate":
    case "medium":
      return "medium";
    case "low":
    case "negligible":
    case "minor":
      return "low";
    case "none":
    case "informational":
    case "info":
      return "info";
    default:
      return null;
  }
}

export interface SeverityInput {
  id?: string;
  aliases?: string[];
  severity?: { type?: string; score?: string }[];
  database_specific?: Record<string, unknown>;
  affected?: { ecosystem_specific?: Record<string, unknown>; database_specific?: Record<string, unknown> }[];
}

export interface SeverityDecision {
  severity: Severity;
  /** The scored vector used, when the decision came from CVSS. */
  cvss?: { version: string; vector: string; score: number };
  /** Where the decision came from. */
  basis: "cvss" | "database" | "ecosystem" | "malicious" | "default";
  /** 0-1: how much the severity itself can be trusted. */
  confidence: number;
}

/**
 * Picks a severity for an OSV record: a known malicious package is always
 * critical, whatever the record says or leaves out. Otherwise a computed CVSS v3 score first, then v2,
 * then the database label (GHSA severity), then ecosystem-specific labels,
 * then "medium" with low confidence. v4-only records use the label.
 */
export function decideSeverity(rec: SeverityInput): SeverityDecision {
  if (isMaliciousAdvisory({ id: rec.id, aliases: rec.aliases })) return { severity: "critical", basis: "malicious", confidence: 1 };
  const scored: CvssScore[] = [];
  for (const s of rec.severity ?? []) {
    if (typeof s?.score !== "string") continue;
    const r = scoreVector(s.score);
    if (r) scored.push(r);
  }
  const best = scored.find((s) => s.version === "3.1") ?? scored.find((s) => s.version === "3.0");
  if (best && best.score !== undefined) {
    return { severity: severityFromScore(best.score), cvss: { version: best.version, vector: best.vector, score: best.score }, basis: "cvss", confidence: 1 };
  }
  const label = severityFromLabel(rec.database_specific?.["severity"]);
  if (label) return { severity: label, basis: "database", confidence: 0.9 };
  const v2 = scored.find((s) => s.version === "2.0");
  if (v2 && v2.score !== undefined) {
    return { severity: severityFromScore(v2.score), cvss: { version: v2.version, vector: v2.vector, score: v2.score }, basis: "cvss", confidence: 0.8 };
  }
  for (const a of rec.affected ?? []) {
    const l = severityFromLabel(a.ecosystem_specific?.["severity"]) ?? severityFromLabel(a.database_specific?.["severity"]);
    if (l) return { severity: l, basis: "ecosystem", confidence: 0.8 };
  }
  return { severity: "medium", basis: "default", confidence: 0.5 };
}
