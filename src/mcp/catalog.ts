// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// A read-only index of built-in rule metadata, used by `bf explain` to
// describe a rule id even when no scan has reported it.

import type { Severity } from "../model.js";
import { SECRET_RULES } from "../secrets/index.js";
import { CODE_RULES } from "../sast/index.js";
import { ACTIONS_RULES } from "../config/actions.js";
import { COMPOSE_RULES } from "../config/compose.js";
import { CRED_RULES } from "../config/credfiles.js";
import { DOCKER_RULES } from "../config/dockerfile.js";
import { K8S_RULES } from "../config/kubernetes.js";
import { TF_RULES } from "../config/terraform.js";

export interface RuleInfo {
  id: string;
  title: string;
  description: string;
  severity: Severity;
  scanner: "secrets" | "sast" | "config" | "license" | "policy";
  cwe?: string[];
  remediation?: string;
}

const OTHER_RULES: RuleInfo[] = [
  {
    id: "BF-LICENSE-DENIED",
    title: "Dependency license not permitted by policy",
    description: "No license choice in the dependency's SPDX expression satisfies the deny and allow lists in .blackfortress.json.",
    severity: "high",
    scanner: "license",
    remediation: "Replace the package with one under an accepted license, or record an approved exception in the policy.",
  },
  {
    id: "BF-LICENSE-UNKNOWN",
    title: "Dependency license unknown",
    description: "The policy has an allow list and the dependency's license could not be determined or parsed.",
    severity: "low",
    scanner: "license",
    remediation: "Confirm the license and add it to the allow list, or replace the package.",
  },
  {
    id: "BF-LICENSE-PROJECT-CONFLICT",
    title: "Strong copyleft dependency in a permissively licensed project",
    description: "Every way of taking the dependency's license includes GPL or AGPL terms, which conflict with distributing the project under its permissive license.",
    severity: "medium",
    scanner: "license",
    remediation: "Replace the dependency with a permissively licensed alternative, or confirm it is not distributed with the project.",
  },
  {
    id: "BF-POLICY-IGNORE-EXPIRED",
    title: "A policy ignore has expired",
    description: "An ignore in .blackfortress.json is past its expiry date, so the findings it covered are active again.",
    severity: "low",
    scanner: "policy",
    remediation: "Fix the findings, or renew the ignore with a fresh reason and expiry.",
  },
  {
    id: "BF-POLICY-IGNORE-TOO-LONG",
    title: "A policy ignore lasts more than a year",
    description: "Risk acceptance must be reviewed at least yearly; this ignore expires more than 365 days from now.",
    severity: "low",
    scanner: "policy",
    remediation: "Shorten the expiry to at most 365 days.",
  },
];

interface RuleLike {
  id: string;
  title: string;
  description: string;
  severity: Severity;
  cwe?: readonly string[];
  remediation?: string;
}

function fromTable(scanner: RuleInfo["scanner"], rules: Iterable<RuleLike>, extra?: (r: RuleLike) => Partial<RuleInfo>): RuleInfo[] {
  const out: RuleInfo[] = [];
  for (const r of rules) {
    const info: RuleInfo = { id: r.id, title: r.title, description: r.description, severity: r.severity, scanner };
    if (r.cwe && r.cwe.length > 0) info.cwe = [...r.cwe];
    if (r.remediation) info.remediation = r.remediation;
    out.push({ ...info, ...(extra ? extra(r) : {}) });
  }
  return out;
}

let index: Map<string, RuleInfo> | undefined;

function buildIndex(): Map<string, RuleInfo> {
  const all: RuleInfo[] = [
    ...fromTable("secrets", SECRET_RULES as readonly RuleLike[], () => ({ cwe: ["CWE-798"], remediation: "Revoke and rotate the credential, then remove it from the code and its history." })),
    ...fromTable("sast", CODE_RULES as readonly RuleLike[]),
    ...[ACTIONS_RULES, COMPOSE_RULES, CRED_RULES, DOCKER_RULES, K8S_RULES, TF_RULES].flatMap((t) => fromTable("config", Object.values(t) as RuleLike[])),
    ...OTHER_RULES,
  ];
  const m = new Map<string, RuleInfo>();
  for (const r of all) if (!m.has(r.id)) m.set(r.id, r);
  return m;
}

/** Built-in rule metadata by id, or undefined. Advisory ids (GHSA, CVE) are not in the catalog. */
export function lookupRule(id: string): RuleInfo | undefined {
  index ??= buildIndex();
  return index.get(id);
}

export function allRules(): RuleInfo[] {
  index ??= buildIndex();
  return [...index.values()];
}
