// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// The shape of a code rule and the regular-expression building blocks rules
// share.

import type { Severity } from "../model.js";
import type { SastLanguage } from "./language.js";

export interface NearCondition {
  pattern: RegExp;
  /** Lines before and after the trigger line to search (the trigger line is always included). */
  before: number;
  after: number;
}

/** What `adjust` and `excludeWhen` see of a match. */
export interface MatchContext {
  /** Comment-stripped code from the match to the end of the line, plus `continuation` lines. */
  tail: string;
  /** Comment-stripped code of the ten lines before and after the match, and its own line. */
  around: string;
  /** The whole file. */
  text: string;
  path: string;
}

export interface Adjustment {
  severity?: Severity;
  /** Replaces the rule's base confidence. */
  confidence?: number;
  /** Appended to the description: why the rating differs from the rule's. */
  note?: string;
}

export interface CodeRule {
  id: string;
  title: string;
  /** What is wrong and how to fix it. */
  description: string;
  /** One-line remediation used for the fix suggestion. */
  remediation: string;
  severity: Severity;
  /** Base confidence, 0-1, before path adjustments. */
  confidence: number;
  cwe: string[];
  languages: SastLanguage[];
  /** Matched against comment-stripped code; the match must start outside a string literal. */
  trigger: RegExp;
  /**
   * The "tail" is the code from the trigger match to the end of the line,
   * plus `continuation` following lines. Every `requires` must match it and
   * no `excludes` may.
   */
  requires?: RegExp[];
  excludes?: RegExp[];
  /** For safe forms a regular expression cannot recognise. */
  excludeWhen?: (m: MatchContext) => boolean;
  /** Lowers (never hides) a match whose context makes it less likely or less serious. */
  adjust?: (m: MatchContext) => Adjustment | null;
  continuation?: number;
  /** Must match the whole comment-stripped trigger line. */
  lineRequires?: RegExp;
  near?: NearCondition;
  /** Must match the raw file text. */
  fileRequires?: RegExp;
  /** The condition that a repair can end while the trigger line stays. Its line is given as Location.restsOn. */
  restsOn?: "near" | "fileRequires";
}

const DQ = String.raw`"(?:[^"\\$#]|\\.|#(?!\{))*"`;
const SQ = String.raw`'(?:[^'\\]|\\.)*'`;
const BT = String.raw`\x60[^\x60$\\]*\x60`;

/** A string literal with no interpolation (f-strings, `${}`, `#{}` and PHP `$var` excluded). */
export const LIT = `(?:[rRbBuU]{0,2}(?:${DQ}|${SQ})|${BT})`;

/** `name(` called with only literal arguments (or none). */
export function literalCall(name: string): RegExp {
  return new RegExp(String.raw`^(?:${name})\s*\(\s*(?:${LIT}\s*(?:,\s*${LIT}\s*)*)?\)`);
}

/** `name(` whose first argument is a literal. */
export function literalFirstArg(name: string): RegExp {
  return new RegExp(String.raw`^(?:${name})\s*\(\s*${LIT}\s*[,)]`);
}

/** Identifiers that suggest the value is a credential or identifier. Case-sensitive on purpose. */
export const SECRET_CONTEXT = /(?:[Tt]oken|TOKEN|[Ss]ecret|SECRET|[Pp]assw(?:or)?d|PASSW(?:OR)?D|[Nn]once|NONCE|\b[Ss]alt\b|SALT|[Ss]ession|SESSION|\b[Oo]tp\b|OTP|[Aa]pi_?[Kk]ey|API_?KEY|[Uu]uid|UUID|[Gg]uid|GUID|\b(?:id|ID|ids|IDs)\b|_id\b|[a-z]Id\b|[Rr]eset_?[Cc]ode|[Vv]erification)/;

/** Words that suggest password handling nearby. */
export const PASSWORD_CONTEXT = /passw(?:or)?d|\bpwd\b|pass_?hash/i;

export const SQL_KEYWORDS = String.raw`\b(?:SELECT|INSERT|UPDATE|DELETE|REPLACE|MERGE|WHERE|FROM|ORDER\s+BY|VALUES)\b`;
