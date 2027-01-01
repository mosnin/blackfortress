// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// License scanning: fills package licenses, evaluates them against the
// policy's deny and allow lists, and flags strong copyleft dependencies in a
// permissively licensed project.

import { affectedVersions, type Finding, type PackageRef, type ScannerOutput } from "../model.js";
import type { Policy } from "../policy.js";
import { fingerprint } from "../fingerprint.js";
import { collectLicenses, detectProjectLicense } from "./collect.js";
import { isPermissive, isStrongCopyleft } from "./detect.js";
import { canonicalTermId, evaluateExpression, expressionTerms, parseSpdx, toDnf } from "./spdx.js";
import type { SpdxTerm } from "./spdx.js";

export { detectLicenseText, isPermissive, isStrongCopyleft } from "./detect.js";
export { normalizeLicense, npmLicenseField, classifierToSpdx } from "./normalize.js";
export { parseSpdx, evaluateExpression, formatSpdx, toDnf, SpdxParseError } from "./spdx.js";
export type { SpdxNode, SpdxTerm, Evaluation, LicensePolicy } from "./spdx.js";
export { collectLicenses, detectProjectLicense } from "./collect.js";

export const LICENSE_SOURCE = "bf-license";
export const LICENSE_SCANNER_VERSION = "0.1.0";
const PARTIAL_UNKNOWN_RATIO = 0.2;

export interface LicenseScanOptions {
  /** Overrides project license detection (mainly for tests and callers that already know it). */
  projectLicense?: string;
}

function packageKey(p: PackageRef): string {
  return `${p.ecosystem}/${p.name}`;
}

function finding(p: PackageRef, ruleId: string, severity: Finding["severity"], title: string, description: string, fixSummary: string, confidence: number): Finding {
  return {
    fingerprint: fingerprint({ kind: "license", ruleId, path: p.manifest, packageKey: packageKey(p) }),
    kind: "license",
    ruleId,
    title,
    description,
    severity,
    confidence,
    location: { path: p.manifest },
    package: p,
    fix: { type: "replace", summary: fixSummary, automatable: false },
    source: LICENSE_SOURCE,
  };
}

/** Adds a further installed version of the same package, with the same problem, to its finding. */
function addVersion(into: Finding, f: Finding): void {
  const have = into.package!.affected!;
  if (have.some((v) => v.version === f.package!.version)) return;
  const affected = [...have, ...affectedVersions(f.package!)].sort((a, b) => a.version.localeCompare(b.version, "en", { numeric: true }));
  const lead = affected[0]!.version === f.package!.version ? f.package! : into.package!;
  into.package = { ...lead, affected };
  into.title += `; ${f.package!.name}@${f.package!.version}${f.package!.license ? ` (${f.package!.license})` : ""}`;
  into.description += `\n\n${f.description}`;
}

/** Lockfiles that record each package's license: an unknown there is a real gap. */
const LICENSE_BEARING_LOCKFILES = /(?:^|\/)(?:package-lock\.json|npm-shrinkwrap\.json|composer\.lock)$/;

function licenseDataExpected(p: PackageRef): boolean {
  return LICENSE_BEARING_LOCKFILES.test(p.manifest);
}

function termIsStrongCopyleft(t: SpdxTerm): boolean {
  return !t.exception && isStrongCopyleft(canonicalTermId(t));
}

/** True when every way of taking the dependency's license includes a GPL or AGPL term without an exception. */
export function requiresStrongCopyleft(expr: string): boolean {
  try {
    return toDnf(parseSpdx(expr)).every((branch) => branch.some(termIsStrongCopyleft));
  } catch {
    return false;
  }
}

/** True when every term of the project's license is permissive. */
export function projectIsPermissive(expr: string): boolean {
  try {
    return expressionTerms(expr).every((t) => !t.exception && isPermissive(canonicalTermId(t)));
  } catch {
    return false;
  }
}

/**
 * Fills package licenses and emits license findings:
 * BF-LICENSE-DENIED (high) when no OR branch satisfies the policy,
 * BF-LICENSE-UNKNOWN (low) when an allow list is set and the license is unknown,
 * BF-LICENSE-PROJECT-CONFLICT (medium) when a permissive project depends on GPL or AGPL code.
 */
export function licenseScan(root: string, packages: PackageRef[], policy: Policy, opts: LicenseScanOptions = {}): ScannerOutput {
  const started = Date.now();
  const { packages: filled } = collectLicenses(root, packages);
  const project = opts.projectLicense ?? detectProjectLicense(root).license;
  const permissiveProject = project !== undefined && projectIsPermissive(project);
  const findings: Finding[] = [];
  const seen = new Map<string, Finding>();
  const push = (f: Finding): void => {
    const prev = seen.get(f.fingerprint);
    if (prev) return addVersion(prev, f);
    // A copy: the package inventory shares the original object.
    f.package = { ...f.package!, affected: affectedVersions(f.package!) };
    seen.set(f.fingerprint, f);
    findings.push(f);
  };
  let unknown = 0;
  let expectedTotal = 0;
  let expectedUnknown = 0;
  for (const p of filled) {
    const id = `${p.name}@${p.version}`;
    const expected = licenseDataExpected(p);
    if (expected) expectedTotal++;
    if (!p.license) {
      unknown++;
      if (expected) expectedUnknown++;
      if (policy.licenses.allow) {
        push(finding(p, "BF-LICENSE-UNKNOWN", "low", `Unknown license: ${id}`, `The license of ${id} could not be determined, and the policy only accepts licenses on its allow list.`, `Confirm the license of ${p.name} and add it to the allow list, or replace the package.`, 0.7));
      }
      continue;
    }
    let denied = false;
    try {
      const ev = evaluateExpression(p.license, policy.licenses);
      if (!ev.acceptable) {
        denied = true;
        const why = ev.denied.length > 0 ? `denied by policy: ${ev.denied.join(", ")}` : `not on the allow list: ${ev.notAllowed.join(", ")}`;
        push(finding(p, "BF-LICENSE-DENIED", "high", `License not permitted: ${id} (${p.license})`, `${id} is licensed ${p.license}, which is ${why}. No license choice in the expression satisfies the policy.`, `Replace ${p.name} with a package under an accepted license, or record an approved exception in the policy.`, 0.9));
      }
    } catch {
      unknown++;
      if (policy.licenses.allow) {
        push(finding(p, "BF-LICENSE-UNKNOWN", "low", `Unparseable license: ${id}`, `The license string "${p.license}" of ${id} is not a valid SPDX expression.`, `Confirm the license of ${p.name} and add it to the allow list, or replace the package.`, 0.6));
      }
      continue;
    }
    if (!denied && permissiveProject && requiresStrongCopyleft(p.license)) {
      push(finding(p, "BF-LICENSE-PROJECT-CONFLICT", "medium", `Copyleft dependency in a ${project} project: ${id}`, `${id} is licensed ${p.license}. Distributing it with this ${project} project generally requires releasing the combined work under the copyleft license.`, `Replace ${p.name} with a permissively licensed alternative, or confirm the dependency is not distributed with the project.`, 0.8));
    }
  }
  const total = filled.length;
  const known = total - unknown;
  // Only packages whose lockfile normally records a license count toward
  // partial coverage. Go, Cargo, Ruby, Python and pnpm/yarn/bun lockfiles carry
  // no license data, so an unknown there is expected and is reported in the
  // detail instead of holding every such project forever.
  const partial = expectedTotal > 0 && expectedUnknown / expectedTotal > PARTIAL_UNKNOWN_RATIO;
  const unexpectedUnknown = unknown - expectedUnknown;
  return {
    findings,
    packages: filled,
    coverage: {
      scanner: "license",
      status: partial ? "partial" : "ran",
      detail:
        `${total} packages, ${known} with a known license, ${unknown} unknown` +
        (unexpectedUnknown > 0 ? ` (${unexpectedUnknown} from lockfiles that record no license; set licenses.allow to turn unknown licenses into findings)` : "") +
        (project ? `; project license ${project}` : ""),
      durationMs: Date.now() - started,
    },
  };
}
