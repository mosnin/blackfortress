// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// Shared rule metadata and finding construction for configuration checks.

import type { Finding, Severity } from "../model.js";
import { fingerprint } from "../fingerprint.js";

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
}

export function toFinding(path: string, hit: Hit): Finding {
  const r = hit.rule;
  const snippet = hit.snippet === undefined ? undefined : clip(hit.snippet.trim(), 200);
  const f: Finding = {
    fingerprint: fingerprint({ kind: "config", ruleId: r.id, path, matched: hit.matched }),
    kind: "config",
    ruleId: r.id,
    title: r.title,
    description: hit.detail ? `${r.description} ${hit.detail}` : r.description,
    severity: hit.severity ?? r.severity,
    confidence: r.confidence ?? 0.9,
    location: { path, startLine: hit.line, ...(snippet ? { snippet } : {}), ...(hit.anchor ? { anchor: true } : {}) },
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
  if (value.length <= 4) return "****";
  return value.slice(0, 2) + "*".repeat(Math.min(12, value.length - 2));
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
