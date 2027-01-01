// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// SPDX license expression parser and policy evaluator, written from the SPDX
// specification's expression grammar: license ids (optionally with "+"),
// LicenseRef/DocumentRef references, WITH exceptions, AND, OR and
// parentheses. WITH binds tightest, then AND, then OR.

export type SpdxNode =
  | { type: "license"; id: string; plus: boolean; exception?: string }
  | { type: "and" | "or"; left: SpdxNode; right: SpdxNode };

export class SpdxParseError extends Error {}

type Token = { t: "id"; v: string } | { t: "and" | "or" | "with" | "(" | ")" };

const ID_RE = /^(?:DocumentRef-[A-Za-z0-9.-]+:)?(?:LicenseRef-)?[A-Za-z0-9][A-Za-z0-9.-]*\+?$/;

export function tokenizeSpdx(expr: string): Token[] {
  const out: Token[] = [];
  const parts = expr.replace(/\(/g, " ( ").replace(/\)/g, " ) ").trim().split(/\s+/).filter(Boolean);
  for (const p of parts) {
    const u = p.toUpperCase();
    if (p === "(" || p === ")") out.push({ t: p });
    else if (u === "AND" && (p === "AND" || p === "and")) out.push({ t: "and" });
    else if (u === "OR" && (p === "OR" || p === "or")) out.push({ t: "or" });
    else if (u === "WITH" && (p === "WITH" || p === "with")) out.push({ t: "with" });
    else if (ID_RE.test(p)) out.push({ t: "id", v: p });
    else throw new SpdxParseError(`invalid token "${p}"`);
  }
  return out;
}

export function parseSpdx(expr: string): SpdxNode {
  const toks = tokenizeSpdx(expr);
  if (toks.length === 0) throw new SpdxParseError("empty expression");
  let i = 0;
  const peek = (): Token | undefined => toks[i];
  const parseOr = (): SpdxNode => {
    let left = parseAnd();
    while (peek()?.t === "or") {
      i++;
      left = { type: "or", left, right: parseAnd() };
    }
    return left;
  };
  const parseAnd = (): SpdxNode => {
    let left = parsePrimary();
    while (peek()?.t === "and") {
      i++;
      left = { type: "and", left, right: parsePrimary() };
    }
    return left;
  };
  const parsePrimary = (): SpdxNode => {
    const tok = toks[i++];
    if (!tok) throw new SpdxParseError("unexpected end of expression");
    if (tok.t === "(") {
      const inner = parseOr();
      if (toks[i++]?.t !== ")") throw new SpdxParseError("missing closing parenthesis");
      return inner;
    }
    if (tok.t !== "id") throw new SpdxParseError(`unexpected ${tok.t}`);
    const plus = tok.v.endsWith("+");
    const node: SpdxNode = { type: "license", id: plus ? tok.v.slice(0, -1) : tok.v, plus };
    if (peek()?.t === "with") {
      i++;
      const exc = toks[i++];
      if (!exc || exc.t !== "id") throw new SpdxParseError("WITH needs an exception id");
      node.exception = exc.v;
    }
    return node;
  };
  const tree = parseOr();
  if (i !== toks.length) throw new SpdxParseError("unexpected trailing tokens");
  return tree;
}

/** Renders a tree back to a canonical expression string with minimal parentheses. */
export function formatSpdx(n: SpdxNode): string {
  if (n.type === "license") return termString(n);
  const side = (c: SpdxNode): string => (n.type === "and" && c.type === "or" ? `(${formatSpdx(c)})` : formatSpdx(c));
  return `${side(n.left)} ${n.type === "and" ? "AND" : "OR"} ${side(n.right)}`;
}

export interface SpdxTerm {
  id: string;
  plus: boolean;
  exception?: string;
}

export function termString(t: SpdxTerm): string {
  return `${t.id}${t.plus ? "+" : ""}${t.exception ? ` WITH ${t.exception}` : ""}`;
}

const MAX_BRANCHES = 512;

/** Disjunctive normal form: a list of OR branches, each a list of AND terms. */
export function toDnf(n: SpdxNode): SpdxTerm[][] {
  if (n.type === "license") return [[{ id: n.id, plus: n.plus, ...(n.exception ? { exception: n.exception } : {}) }]];
  const l = toDnf(n.left);
  const r = toDnf(n.right);
  if (n.type === "or") return [...l, ...r].slice(0, MAX_BRANCHES);
  const out: SpdxTerm[][] = [];
  for (const a of l) for (const b of r) {
    if (out.length >= MAX_BRANCHES) return out;
    out.push([...a, ...b]);
  }
  return out;
}

/** The SPDX id a term reduces to for policy matching: "GPL-2.0+" is GPL-2.0-or-later, deprecated GPL ids map to -only. */
export function canonicalTermId(t: SpdxTerm): string {
  const m = /^(A?GPL|LGPL|GFDL)-(\d\.\d)(-only|-or-later)?$/i.exec(t.id);
  if (m) {
    const fam = m[1]!.toUpperCase();
    const suffix = t.plus ? "-or-later" : (m[3]?.toLowerCase() ?? "-only");
    return `${fam}-${m[2]}${suffix}`;
  }
  return t.plus ? `${t.id}+` : t.id;
}

export interface LicensePolicy {
  deny: string[];
  allow?: string[];
}

export interface Evaluation {
  acceptable: boolean;
  /** Terms that hit the deny list (in branches that made the expression unacceptable). */
  denied: string[];
  /** Terms not on the allow list, when an allow list is set. */
  notAllowed: string[];
  /** The first acceptable branch, when there is one. */
  chosen?: string[];
}

/** Lower-cased policy entries, with deprecated GPL-family ids mapped like terms are. */
function normList(list: string[]): Set<string> {
  const out = new Set<string>();
  for (const raw of list) {
    const x = raw.trim();
    out.add(x.toLowerCase());
    const w = /^(\S+?)(\+)?(?:\s+WITH\s+(\S+))?$/i.exec(x);
    if (w) {
      const id = canonicalTermId({ id: w[1]!, plus: !!w[2] });
      out.add((w[3] ? `${id} with ${w[3]}` : id).toLowerCase());
    }
  }
  return out;
}

function termKeys(t: SpdxTerm): string[] {
  const base = canonicalTermId(t).toLowerCase();
  const keys = [base, t.id.toLowerCase()];
  if (t.plus) keys.push(`${t.id.toLowerCase()}+`);
  return keys;
}

export function termDenied(t: SpdxTerm, deny: Set<string>, allow?: Set<string>): boolean {
  if (t.exception && allow?.has(`${canonicalTermId(t)} with ${t.exception}`.toLowerCase())) return false;
  return termKeys(t).some((k) => deny.has(k)) || (!!t.exception && deny.has(`${canonicalTermId(t)} with ${t.exception}`.toLowerCase()));
}

export function termAllowed(t: SpdxTerm, allow: Set<string>): boolean {
  if (t.exception && allow.has(`${canonicalTermId(t)} with ${t.exception}`.toLowerCase())) return true;
  return termKeys(t).some((k) => allow.has(k));
}

/**
 * An expression is acceptable when some OR branch has every AND term not
 * denied and, if an allow list is set, every term allowed.
 */
export function evaluateExpression(expr: string | SpdxNode, policy: LicensePolicy): Evaluation {
  const tree = typeof expr === "string" ? parseSpdx(expr) : expr;
  const deny = normList(policy.deny);
  const allow = policy.allow ? normList(policy.allow) : undefined;
  const denied = new Set<string>();
  const notAllowed = new Set<string>();
  for (const branch of toDnf(tree)) {
    let ok = true;
    for (const t of branch) {
      if (termDenied(t, deny, allow)) {
        denied.add(termString(t));
        ok = false;
      } else if (allow && !termAllowed(t, allow)) {
        notAllowed.add(termString(t));
        ok = false;
      }
    }
    if (ok) return { acceptable: true, denied: [], notAllowed: [], chosen: branch.map(termString) };
  }
  return { acceptable: false, denied: [...denied], notAllowed: [...notAllowed] };
}

/** All distinct terms in an expression. */
export function expressionTerms(expr: string | SpdxNode): SpdxTerm[] {
  const tree = typeof expr === "string" ? parseSpdx(expr) : expr;
  const out: SpdxTerm[] = [];
  const visit = (n: SpdxNode): void => {
    if (n.type === "license") out.push({ id: n.id, plus: n.plus, ...(n.exception ? { exception: n.exception } : {}) });
    else {
      visit(n.left);
      visit(n.right);
    }
  };
  visit(tree);
  return out;
}
