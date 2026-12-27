// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// Shared rule metadata and finding construction for configuration checks.

import type { Finding, Severity } from "../model.js";
import { fingerprint } from "../fingerprint.js";
import { places, readSnippet, tokenAt, type Text } from "../rules/words.js";
import { REDACTION_MARK } from "../secrets/redact.js";

export const CONFIG_SOURCE = "bf-config";

export interface ConfigRule {
  id: string;
  title: string;
  description: string;
  severity: Severity;
  cwe?: string[];
  remediation: string;
  /** 0-1; defaults to 0.9. */
  confidence?: number;
}

export interface Hit {
  rule: ConfigRule;
  line: number;
  /** Short excerpt for the report. Must already be redacted when it may contain a secret. */
  snippet?: string;
  /** Stable text that identifies the problem within the file (never a raw secret). */
  matched: string;
  /** Overrides rule.severity, e.g. first-party actions are rated lower. */
  severity?: Severity;
  /** Extra detail appended to the description. */
  detail?: string;
  /** The line only names the place; see Location.anchor. */
  anchor?: true;
  /** Further lines it takes; see Location.restsOn. */
  restsOn?: { line: number; text: string }[];
}

/** How far behind the line of a hit its quote is looked for: a long RUN instruction. */
const QUOTE_TOKENS = 2000;

/**
 * What a check quotes, as the file has it, so that the line can be found again:
 * with "..." where its line has more words, and the line itself when the check
 * describes it in words of its own.
 */
function quote(text: Text, line: number, quoted: string): string {
  const old = readSnippet(quoted);
  const from = tokenAt(text, line - 1);
  const [at] = places(text, old, from, Math.min(text.tokens.length, from + QUOTE_TOKENS));
  if (at === undefined) return quoted.includes(REDACTION_MARK) ? quoted : (text.raw[line - 1]?.trim() || quoted);
  const more = old.start === undefined && text.right[at + old.tokens.length - 1] !== undefined;
  return `${text.left[at] === undefined ? "" : "... "}${quoted}${more ? " ..." : ""}`;
}

export function toFinding(path: string, hit: Hit, text: Text): Finding {
  const r = hit.rule;
  const quoted = (line: number, s: string): string => clip((hit.anchor ? s : quote(text, line, s.trim())).trim(), 200);
  const snippet = hit.snippet === undefined ? undefined : quoted(hit.line, hit.snippet);
  const f: Finding = {
    fingerprint: fingerprint({ kind: "config", ruleId: r.id, path, matched: hit.matched }),
    kind: "config",
    ruleId: r.id,
    title: r.title,
    description: hit.detail ? `${r.description} ${hit.detail}` : r.description,
    severity: hit.severity ?? r.severity,
    confidence: r.confidence ?? 0.9,
    location: { path, startLine: hit.line, ...(snippet ? { snippet } : {}), ...(hit.anchor ? { anchor: true } : {}), ...(hit.restsOn?.length ? { restsOn: hit.restsOn.map((l) => quoted(l.line, l.text)) } : {}) },
    fix: { type: "edit", summary: r.remediation, automatable: false },
    source: CONFIG_SOURCE,
  };
  if (r.cwe && r.cwe.length > 0) {
    f.cwe = [...r.cwe];
    f.references = [...r.cwe];
  }
  return f;
}

function clip(s: string, n: number): string {
  return s.length > n ? s.slice(0, n - 3) + "..." : s;
}

/** Keeps the first few characters of a secret value and masks the rest. */
export function redactValue(value: string): string {
  if (value.length <= 4) return REDACTION_MARK;
  return value.slice(0, 2) + "*".repeat(Math.max(REDACTION_MARK.length, Math.min(12, value.length - 2)));
}

/** Image reference check shared by Dockerfile, Kubernetes and Compose rules. */
export function imageTagProblem(image: string): "latest" | "untagged" | undefined {
  const ref = image.trim();
  if (ref === "" || ref.includes("$") || ref.includes("{{") || ref === "scratch") return undefined;
  if (ref.includes("@sha256:") || ref.includes("@sha512:")) return undefined;
  const lastSlash = ref.lastIndexOf("/");
  const nameAndTag = ref.slice(lastSlash + 1);
  const colon = nameAndTag.indexOf(":");
  if (colon < 0) return "untagged";
  const tag = nameAndTag.slice(colon + 1);
  if (tag === "") return "untagged";
  if (tag.toLowerCase() === "latest") return "latest";
  return undefined;
}
