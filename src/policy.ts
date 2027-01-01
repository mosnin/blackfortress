// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// .blackfortress.json: the per-repository policy. Ignores must carry a reason
// and an expiry; an expired ignore stops applying and is reported as a policy
// finding so risk acceptance never silently becomes permanent.

import { existsSync, readFileSync, realpathSync } from "node:fs";
import { join } from "node:path";
import type { Finding, ScannerId, Severity } from "./model.js";
import { fingerprint } from "./fingerprint.js";
import { compileGlob, type GlobMatcher } from "./glob.js";
import { isInside } from "./safefs.js";

export const POLICY_FILE = ".blackfortress.json";
const MAX_IGNORE_DAYS = 365;

export interface IgnoreRule {
  /** Match by exact fingerprint, by rule/advisory id, or by path glob (with optional rule). At least one is required. */
  fingerprint?: string;
  ruleId?: string;
  path?: string;
  reason: string;
  /** ISO date (YYYY-MM-DD). Required. */
  expires: string;
  owner?: string;
}

export interface Policy {
  failOn: Severity;
  /** Paths (globs) never scanned, in addition to the built-in list. */
  exclude: string[];
  ignores: IgnoreRule[];
  licenses: { deny: string[]; allow?: string[] };
  scanners: { disable: ScannerId[] };
  /** Commands the harness runs to prove a fix does not break behaviour, e.g. ["npm test"]. */
  verify: { commands: string[] };
}

export const DEFAULT_POLICY: Policy = {
  failOn: "high",
  exclude: [],
  ignores: [],
  licenses: { deny: ["AGPL-1.0-only", "AGPL-1.0-or-later", "AGPL-3.0-only", "AGPL-3.0-or-later", "SSPL-1.0", "BUSL-1.1", "CC-BY-NC-4.0", "CC-BY-NC-SA-4.0", "CC-BY-NC-ND-4.0", "Commons-Clause"] },
  scanners: { disable: [] },
  verify: { commands: [] },
};

export class PolicyError extends Error {}

const SEVERITIES = new Set(["critical", "high", "medium", "low", "info"]);

export function loadPolicy(root: string): { policy: Policy; source: string | null; raw: string } {
  const file = join(root, POLICY_FILE);
  if (!existsSync(file)) return { policy: structuredClone(DEFAULT_POLICY), source: null, raw: "" };
  // Its text is quoted in errors, so a link must not lead to a file the repository does not hold.
  if (!isInside(realpathSync(root), realpathSync(file))) throw new PolicyError(`${POLICY_FILE} is a link to a file outside the scanned directory`);
  const raw = readFileSync(file, "utf8");
  if (raw.length > 256 * 1024) throw new PolicyError(`${POLICY_FILE} is larger than 256 KiB`);
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch (e) {
    throw new PolicyError(`${POLICY_FILE} is not valid JSON: ${(e as Error).message}`);
  }
  try {
    return { policy: validatePolicy(parsed), source: POLICY_FILE, raw };
  } catch (e) {
    throw new PolicyError(`${POLICY_FILE}: ${(e as Error).message}`);
  }
}

export function validatePolicy(input: unknown): Policy {
  if (!input || typeof input !== "object" || Array.isArray(input)) throw new PolicyError("policy must be a JSON object");
  const o = input as Record<string, unknown>;
  const p = structuredClone(DEFAULT_POLICY);
  if (o.failOn !== undefined) {
    if (typeof o.failOn !== "string" || !SEVERITIES.has(o.failOn)) throw new PolicyError("failOn must be one of critical, high, medium, low, info");
    p.failOn = o.failOn as Severity;
  }
  if (o.exclude !== undefined) p.exclude = stringArray(o.exclude, "exclude");
  if (o.ignores !== undefined) {
    if (!Array.isArray(o.ignores)) throw new PolicyError("ignores must be an array");
    p.ignores = o.ignores.map((r, i) => validateIgnore(r, i));
  }
  if (o.licenses !== undefined) {
    const l = o.licenses as Record<string, unknown>;
    if (!l || typeof l !== "object") throw new PolicyError("licenses must be an object");
    if (l.deny !== undefined) p.licenses.deny = stringArray(l.deny, "licenses.deny");
    if (l.allow !== undefined) p.licenses.allow = stringArray(l.allow, "licenses.allow");
  }
  if (o.scanners !== undefined) {
    const s = o.scanners as Record<string, unknown>;
    if (s.disable !== undefined) p.scanners.disable = stringArray(s.disable, "scanners.disable");
  }
  if (o.verify !== undefined) {
    const v = o.verify as Record<string, unknown>;
    if (v.commands !== undefined) p.verify.commands = stringArray(v.commands, "verify.commands");
  }
  return p;
}

function stringArray(v: unknown, name: string): string[] {
  if (!Array.isArray(v) || !v.every((x) => typeof x === "string")) throw new PolicyError(`${name} must be an array of strings`);
  return v as string[];
}

function validateIgnore(r: unknown, i: number): IgnoreRule {
  const where = `ignores[${i}]`;
  if (!r || typeof r !== "object") throw new PolicyError(`${where} must be an object`);
  const o = r as Record<string, unknown>;
  for (const k of ["fingerprint", "ruleId", "path", "reason", "expires", "owner"]) {
    if (o[k] !== undefined && typeof o[k] !== "string") throw new PolicyError(`${where}.${k} must be a string`);
  }
  if (!o.fingerprint && !o.ruleId && !o.path) throw new PolicyError(`${where} needs fingerprint, ruleId or path`);
  if (!o.reason || String(o.reason).trim().length < 3) throw new PolicyError(`${where}.reason is required`);
  if (!o.expires || !/^\d{4}-\d{2}-\d{2}$/.test(String(o.expires)) || Number.isNaN(Date.parse(String(o.expires)))) {
    throw new PolicyError(`${where}.expires must be a date in YYYY-MM-DD form`);
  }
  return o as unknown as IgnoreRule;
}

/**
 * Minimal glob: ** matches any path segments, * matches within a segment, ? one character.
 * Patterns come from the scanned repository, so matching never uses a
 * backtracking regular expression: the returned RegExp's `test` is replaced
 * by a polynomial-time segment matcher (see glob.ts). Use `test` only; the
 * regex source is the escaped pattern text, kept for display.
 */
export function globToRegExp(glob: string): RegExp {
  const m = policyGlobMatcher(glob);
  const re = new RegExp("^" + glob.slice(0, 256).replace(/[.*+?^${}()|[\]\\]/g, "\\$&") + "$");
  Object.defineProperty(re, "test", { value: (s: string) => m.test(String(s)), enumerable: false });
  return re;
}

/** The matcher behind globToRegExp. */
export function policyGlobMatcher(glob: string): GlobMatcher {
  return compileGlob(glob, { looseDoubleStar: "deep", trailingGlobstarNeedsOne: true });
}

function ignoreMatches(rule: IgnoreRule, f: Finding): boolean {
  if (rule.fingerprint && rule.fingerprint !== f.fingerprint) return false;
  if (rule.ruleId && rule.ruleId !== f.ruleId && !(f.references ?? []).includes(rule.ruleId)) return false;
  if (rule.path) {
    const p = f.location?.path ?? f.package?.manifest;
    if (!p || !policyGlobMatcher(rule.path).test(p)) return false;
  }
  return true;
}

/** The rule id an ignore names to accept that a lockfile or manifest is not checked, and nothing else. */
export const NOT_READ_RULE_ID = "BF-SCA-NOT-READ";

/**
 * The ignore that accepts leaving the dependencies of `path` unchecked: it
 * must name the path, be unexpired, and either name no rule (then it accepts
 * every finding there too) or name NOT_READ_RULE_ID.
 */
export function notReadIgnore(policy: Policy, path: string, today: Date = new Date()): IgnoreRule | undefined {
  const todayIso = today.toISOString().slice(0, 10);
  return policy.ignores.find((r) => r.expires >= todayIso && acceptsNotRead(r) && policyGlobMatcher(r.path!).test(path));
}

/** True for ignores that accept unread files at their path. */
export function acceptsNotRead(r: Pick<IgnoreRule, "fingerprint" | "ruleId" | "path">): boolean {
  return !r.fingerprint && (!r.ruleId || r.ruleId === NOT_READ_RULE_ID) && !!r.path;
}

/**
 * Applies ignores. Returns the findings with `suppressed` set where an active
 * ignore matches, plus policy findings for expired or over-long ignores.
 */
export function applyPolicy(findings: Finding[], policy: Policy, today: Date = new Date()): Finding[] {
  const todayIso = today.toISOString().slice(0, 10);
  const maxIso = new Date(today.getTime() + MAX_IGNORE_DAYS * 86400000).toISOString().slice(0, 10);
  const out: Finding[] = [];
  for (const f of findings) {
    const rule = policy.ignores.find((r) => r.expires >= todayIso && ignoreMatches(r, f));
    if (rule) out.push({ ...f, suppressed: { reason: rule.reason, owner: rule.owner, expires: rule.expires, by: "policy" } });
    else out.push(f);
  }
  policy.ignores.forEach((r, i) => {
    if (r.expires < todayIso) {
      out.push(policyFinding("BF-POLICY-IGNORE-EXPIRED", `Ignore ${i} expired on ${r.expires}`, `The ignore for ${describe(r)} expired; the findings it covered are active again. Fix them, or renew the ignore with a fresh reason.`, "low", i));
    } else if (r.expires > maxIso) {
      out.push(policyFinding("BF-POLICY-IGNORE-TOO-LONG", `Ignore ${i} lasts more than ${MAX_IGNORE_DAYS} days`, `The ignore for ${describe(r)} expires ${r.expires}. Risk acceptance must be reviewed at least yearly.`, "low", i));
    }
  });
  return out;
}

function describe(r: IgnoreRule): string {
  return [r.ruleId, r.path, r.fingerprint].filter(Boolean).join(" ");
}

function policyFinding(ruleId: string, title: string, description: string, severity: Severity, index: number): Finding {
  return {
    fingerprint: fingerprint({ kind: "policy", ruleId, path: POLICY_FILE, matched: String(index) }),
    kind: "policy",
    ruleId,
    title,
    description,
    severity,
    confidence: 1,
    location: { path: POLICY_FILE },
    source: "bf-policy",
  };
}
