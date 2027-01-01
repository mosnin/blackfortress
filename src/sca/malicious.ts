// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// Known malicious packages. The OSV database publishes them under ids that
// start with "MAL-", sometimes only as an alias of another advisory. Such a
// package is never a "medium, upgrade it" matter: it is critical, it has to be
// removed, and whatever its install could reach has to be treated as exposed.

import { affectedVersions, type Finding, type FixSuggestion, type PackageRef } from "../model.js";

const MALICIOUS_ID = /^MAL-/i;

/** What isMaliciousAdvisory can judge: one id, a list of ids, a finding, or an OSV record. */
export type AdvisoryIdentity =
  | string
  | Iterable<string>
  | { ruleId?: string; id?: string; references?: readonly unknown[]; aliases?: readonly unknown[] };

/** True when the advisory, or any of its aliases, marks a malicious package. */
export function isMaliciousAdvisory(x: AdvisoryIdentity | null | undefined): boolean {
  if (x === null || x === undefined) return false;
  if (typeof x === "string") return MALICIOUS_ID.test(x.trim());
  if (Symbol.iterator in x) return [...x].some(isMaliciousId);
  return [x.ruleId, x.id, ...list(x.references), ...list(x.aliases)].some(isMaliciousId);
}

function isMaliciousId(v: unknown): boolean {
  return typeof v === "string" && MALICIOUS_ID.test(v.trim());
}

/** An OSV record's references are objects and a hostile one may hold anything, so only arrays count. */
function list(v: unknown): unknown[] {
  return Array.isArray(v) ? v : [];
}

/** The remedy for a malicious package. Never an upgrade: a newer version does not undo what the install ran. */
export function maliciousFix(pkg: Pick<PackageRef, "name" | "version" | "affected">): FixSuggestion {
  const versions = (pkg.affected && pkg.affected.length > 0 ? pkg.affected.map((v) => v.version) : [pkg.version]).filter(Boolean).join(", ");
  return {
    type: "remove",
    summary:
      `Remove ${pkg.name}${versions ? " " + versions : ""}: it is a known malicious package, so upgrading is not enough. ` +
      "Treat every machine and CI job that installed it as exposed, and rotate the credentials the install could reach.",
    automatable: false,
  };
}

const NO_UPGRADE = "This is a known malicious package: remove it. An upgrade is not a remedy.";

function sameName(a: PackageRef, b: PackageRef): boolean {
  return a.ecosystem === b.ecosystem && a.name === b.name && a.manifest === b.manifest;
}

/**
 * Makes every finding on a malicious package say so. A malicious finding
 * becomes critical, and both it and any other advisory on the same installed
 * version lose their upgrade target: installing a further version of a package
 * known to be hostile is not a fix. Idempotent. Input findings are not changed.
 */
export function applyMaliciousRemedy(findings: readonly Finding[]): Finding[] {
  const bad = findings.filter((f) => f.kind === "dependency" && isMaliciousAdvisory(f));
  if (bad.length === 0) return [...findings];
  return findings.map((f) => {
    if (f.kind !== "dependency") return f;
    const own = isMaliciousAdvisory(f);
    if (!own) {
      const p = f.package;
      if (!p) return f;
      const here = new Set(affectedVersions(p).map((v) => v.version));
      const hit = bad.some((b) => b.package && sameName(b.package, p) && affectedVersions(b.package).some((v) => here.has(v.version)));
      if (!hit) return f;
    }
    const out: Finding = { ...f };
    if (own) {
      out.severity = "critical";
      out.confidence = Math.max(f.confidence, 0.95);
    }
    if (f.package) {
      const p: PackageRef = { ...f.package };
      if (p.affected) p.affected = p.affected.map(({ targetVersion: _dropped, ...rest }) => rest);
      out.package = p;
    }
    out.fix = maliciousFix(out.package ?? { name: "the package", version: "" });
    const paragraphs = f.description.split("\n\n").filter((x) => x !== NO_UPGRADE && !/^(?:Fixed in[: ]|No fixed version published\.)/.test(x));
    out.description = [...paragraphs, NO_UPGRADE].join("\n\n");
    return out;
  });
}
