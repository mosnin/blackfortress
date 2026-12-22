// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// Risk acceptance: appends one validated ignore to .blackfortress.json.
// Every ignore needs a reason and an expiry no more than 365 days ahead.
// Other keys in the file, including ones BlackFortress does not know, are
// kept as they are.

import { existsSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { POLICY_FILE, PolicyError, validatePolicy, type IgnoreRule } from "../policy.js";
import { HarnessInputError } from "./errors.js";
import type { AddIgnoreOptions, AddIgnoreResult } from "./types.js";
import { errorMessage, writeFileAtomic } from "./util.js";

export const MAX_IGNORE_DAYS = 365;
const MIN_REASON = 10;

function sameTarget(a: IgnoreRule, b: IgnoreRule): boolean {
  return (a.fingerprint ?? "") === (b.fingerprint ?? "") && (a.ruleId ?? "") === (b.ruleId ?? "") && (a.path ?? "") === (b.path ?? "");
}

/** Checks one rule on its own: target, reason, expiry window. */
export function validateIgnoreRule(rule: IgnoreRule, now: Date): IgnoreRule {
  if (!rule || typeof rule !== "object") throw new HarnessInputError("ignore rule must be an object");
  const clean: IgnoreRule = { reason: String(rule.reason ?? "").trim(), expires: String(rule.expires ?? "").trim() };
  if (rule.fingerprint) clean.fingerprint = String(rule.fingerprint).trim();
  if (rule.ruleId) clean.ruleId = String(rule.ruleId).trim();
  if (rule.path) clean.path = String(rule.path).trim();
  if (rule.owner) clean.owner = String(rule.owner).trim();
  if (!clean.fingerprint && !clean.ruleId && !clean.path) throw new HarnessInputError("an ignore needs a fingerprint, a ruleId or a path");
  if (clean.path === "**" || clean.path === "**/*" || clean.path === "*") {
    if (!clean.ruleId && !clean.fingerprint) throw new HarnessInputError("an ignore for every path needs a ruleId or fingerprint as well");
  }
  if (clean.reason.length < MIN_REASON) throw new HarnessInputError(`the reason must say why the risk is accepted (at least ${MIN_REASON} characters)`);
  if (!/^\d{4}-\d{2}-\d{2}$/.test(clean.expires) || Number.isNaN(Date.parse(clean.expires))) throw new HarnessInputError("expires must be a date in YYYY-MM-DD form");
  const today = now.toISOString().slice(0, 10);
  const max = new Date(now.getTime() + MAX_IGNORE_DAYS * 86400000).toISOString().slice(0, 10);
  if (clean.expires < today) throw new HarnessInputError(`expires ${clean.expires} is in the past`);
  if (clean.expires > max) throw new HarnessInputError(`expires ${clean.expires} is more than ${MAX_IGNORE_DAYS} days away (latest allowed: ${max})`);
  return clean;
}

export function addIgnore(root: string, rule: IgnoreRule, opts: AddIgnoreOptions = {}): AddIgnoreResult {
  const now = opts.now ?? new Date();
  const abs = resolve(root);
  if (!existsSync(abs)) throw new HarnessInputError(`${abs} does not exist`);
  const clean = validateIgnoreRule(rule, now);
  const path = join(abs, POLICY_FILE);
  let doc: Record<string, unknown> = {};
  if (existsSync(path)) {
    const text = readFileSync(path, "utf8");
    try {
      const v = JSON.parse(text) as unknown;
      if (!v || typeof v !== "object" || Array.isArray(v)) throw new Error("not an object");
      doc = v as Record<string, unknown>;
    } catch (e) {
      throw new HarnessInputError(`${POLICY_FILE} is not a valid JSON object (${errorMessage(e)}); fix it before adding an ignore`);
    }
  }
  const existing = doc["ignores"];
  if (existing !== undefined && !Array.isArray(existing)) throw new HarnessInputError(`${POLICY_FILE}: ignores must be an array`);
  const list = [...((existing as unknown[] | undefined) ?? [])];
  if (list.some((r) => r && typeof r === "object" && sameTarget(r as IgnoreRule, clean))) {
    throw new HarnessInputError("an ignore for the same fingerprint, ruleId and path already exists; edit it instead of adding another");
  }
  list.push(clean);
  const next = { ...doc, ignores: list };
  let policy;
  try {
    policy = validatePolicy(next);
  } catch (e) {
    if (e instanceof PolicyError) throw new HarnessInputError(`the policy would be invalid: ${e.message}`);
    throw e;
  }
  writeFileAtomic(path, JSON.stringify(next, null, 2) + "\n", abs);
  return { path, rule: clean, policy };
}
