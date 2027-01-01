// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// Builds and checks a risk acceptance (an ignore rule) before the harness
// writes it to .blackfortress.json. Shared by `bf ignore` and the MCP
// accept_risk tool so both enforce the same rules.

import type { IgnoreRule } from "../policy.js";

/** Matches policy.ts: risk acceptance must be reviewed at least yearly. */
export const MAX_ACCEPT_DAYS = 365;
const FINGERPRINT_RE = /^bf1:[0-9a-f]{32}$/;
const RULE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;

export class AcceptError extends Error {}

export interface AcceptInput {
  /** A fingerprint ("bf1:...") or a rule or advisory id. */
  target: string;
  reason: string;
  expires: string;
  owner?: string;
}

export function isFingerprint(s: string): boolean {
  return FINGERPRINT_RE.test(s);
}

/** Validates the input against `today` (UTC date) and returns the rule to store. */
export function buildIgnoreRule(input: AcceptInput, today: Date = new Date()): IgnoreRule {
  const target = input.target.trim();
  if (!target) throw new AcceptError("a fingerprint or rule id is required");
  const reason = input.reason.replace(/\s+/g, " ").trim();
  if (reason.length < 3) throw new AcceptError("a reason of at least 3 characters is required");
  if (reason.length > 500) throw new AcceptError("the reason must be at most 500 characters");
  if (!/^\d{4}-\d{2}-\d{2}$/.test(input.expires)) throw new AcceptError("expires must be a date in YYYY-MM-DD form");
  const exp = new Date(input.expires + "T00:00:00Z");
  if (Number.isNaN(exp.getTime()) || exp.toISOString().slice(0, 10) !== input.expires) throw new AcceptError("expires is not a valid date");
  const todayIso = today.toISOString().slice(0, 10);
  const maxIso = new Date(today.getTime() + MAX_ACCEPT_DAYS * 86400000).toISOString().slice(0, 10);
  if (input.expires <= todayIso) throw new AcceptError("expires must be in the future");
  if (input.expires > maxIso) throw new AcceptError(`expires must be at most ${MAX_ACCEPT_DAYS} days from today (${maxIso})`);
  const rule: IgnoreRule = isFingerprint(target)
    ? { fingerprint: target, reason, expires: input.expires }
    : RULE_ID_RE.test(target)
      ? { ruleId: target, reason, expires: input.expires }
      : (() => {
          throw new AcceptError("the target must be a fingerprint (bf1:...) or a rule id");
        })();
  if (input.owner !== undefined) {
    const owner = input.owner.trim();
    if (owner.length === 0 || owner.length > 200) throw new AcceptError("owner must be 1 to 200 characters");
    rule.owner = owner;
  }
  return rule;
}
