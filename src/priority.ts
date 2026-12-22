// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// The one order in which findings are worked through: known malware, then
// known exploited, then severity, then runtime before dev-only. Every list,
// plan and digest uses it, so an agent reading any of them starts at the same
// finding. It decides order only: never severity, verdict or suppression.

import { SEVERITY_ORDER } from "./model.js";
import type { Finding, Severity } from "./model.js";
import { isMaliciousAdvisory } from "./sca/malicious.js";

/** Where a finding, or a group fixed together, stands. Compare with comparePriority. */
export interface Priority {
  malware: boolean;
  /** Listed as exploited in the wild. False also when the list could not be read: see inputs.prioritization. */
  exploited: boolean;
  severity: Severity;
  /** Known to be reached through devDependencies only. Unknown counts as runtime. */
  devOnly: boolean;
}

/** The priority of a group: malware or exploited if any finding is, the worst severity, dev-only if all findings are. */
export function priorityOf(findings: Finding | readonly Finding[]): Priority {
  const list = Array.isArray(findings) ? (findings as readonly Finding[]) : [findings as Finding];
  const out: Priority = { malware: false, exploited: false, severity: "info", devOnly: list.length > 0 };
  for (const f of list) {
    if (f.kind === "dependency" && isMaliciousAdvisory(f)) out.malware = true;
    if (f.exploited) out.exploited = true;
    if (SEVERITY_ORDER[f.severity] > SEVERITY_ORDER[out.severity]) out.severity = f.severity;
    if (f.exposure?.scope !== "dev") out.devOnly = false;
  }
  return out;
}

/** Negative when `a` comes first. 0 when only a tie-breaker of the caller's can tell them apart. */
export function comparePriority(a: Priority, b: Priority): number {
  return (
    Number(b.malware) - Number(a.malware) ||
    Number(b.exploited) - Number(a.exploited) ||
    SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity] ||
    Number(a.devOnly) - Number(b.devOnly)
  );
}

const cmp = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);
const pathOf = (f: Finding): string => f.location?.path ?? f.package?.manifest ?? "";

/** By priority, then rule id, path and fingerprint for stable output. */
export function compareFindings(a: Finding, b: Finding): number {
  return comparePriority(priorityOf(a), priorityOf(b)) || a.ruleId.localeCompare(b.ruleId) || cmp(pathOf(a), pathOf(b)) || cmp(a.fingerprint, b.fingerprint);
}

/** Findings in the order to work on them. A new array; the input is not touched. */
export function sortFindings(findings: Finding[]): Finding[] {
  return [...findings].sort(compareFindings);
}
