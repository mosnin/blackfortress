// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// Fix plans. Turns the active findings of a scan into ordered, reviewable
// work items: one upgrade per package and manifest, one rotation per exposed
// secret, one edit per code or configuration finding. Plans are proposals;
// nothing here changes a file.

import { sha256 } from "../hash.js";
import { affectedVersions, SEVERITY_ORDER, type AffectedVersion, type Finding, type Location, type ScanResult, type Severity } from "../model.js";
import { POLICY_FILE } from "../policy.js";
import { isAdvisory } from "../sca/download.js";
import { compareVersions } from "../sca/version.js";
import { isMaliciousAdvisory, maliciousFix } from "../sca/malicious.js";
import { combinedFix, managerFor, upgradeCommands } from "../sca/fix.js";
import { comparePriority, priorityOf, type Priority } from "../priority.js";
import { exploitedText } from "../report/util.js";
import type { FixPlan } from "./types.js";
import { exists, findingPath, posixDirname, posixJoin } from "./util.js";

/** Manifests that usually change together with a lockfile, by lockfile name. */
const SIBLING_MANIFESTS: Record<string, string[]> = {
  "package-lock.json": ["package.json"],
  "npm-shrinkwrap.json": ["package.json"],
  "pnpm-lock.yaml": ["package.json"],
  "yarn.lock": ["package.json"],
  "bun.lock": ["package.json"],
  "Pipfile.lock": ["Pipfile"],
  "poetry.lock": ["pyproject.toml"],
  "uv.lock": ["pyproject.toml"],
  "go.mod": ["go.sum"],
  "go.sum": ["go.mod"],
  "Cargo.lock": ["Cargo.toml"],
  "Gemfile.lock": ["Gemfile"],
  "gems.locked": ["gems.rb"],
  "composer.lock": ["composer.json"],
};

const KIND_ORDER: Record<FixPlan["kind"], number> = { remove: 0, "rotate-secret": 1, upgrade: 2, edit: 3, "replace-license": 4, policy: 5 };

/**
 * Builds fix plans for every active (not suppressed) finding in `result`.
 * `root` is used only to check which sibling manifests exist, so the list of
 * files expected to change is accurate.
 */
export function planFixes(result: ScanResult, root: string): FixPlan[] {
  const active = result.findings.filter((f) => !f.suppressed);
  const plans: Ranked[] = [];
  const add = (plan: FixPlan, findings: readonly Finding[]): void => {
    const exploited = [...new Set(findings.map(exploitedText).filter((x) => x !== undefined))];
    if (exploited.length > 0) plan.notes.push(`Known to be exploited, so fix this first: ${exploited.join("; ")}.`);
    plans.push({ plan, priority: priorityOf(findings) });
  };
  const byPackage = new Map<string, Finding[]>();
  for (const f of active) {
    if (isAdvisory(f) && f.package) {
      const key = `${f.package.manifest}\u0000${f.package.ecosystem}\u0000${f.package.name}`;
      const list = byPackage.get(key) ?? [];
      list.push(f);
      byPackage.set(key, list);
    } else if (f.kind === "secret") add(secretPlan(f), [f]);
    else if (f.kind === "license") add(licensePlan(f), [f]);
    else if (f.kind === "policy") add(policyPlan(f), [f]);
    else add(editPlan(f), [f]);
  }
  for (const group of byPackage.values()) add(group.some(isMaliciousAdvisory) ? removePlan(group, root) : upgradePlan(group, root), group);
  return plans.sort(comparePlans).map((p) => p.plan);
}

interface Ranked {
  plan: FixPlan;
  priority: Priority;
}

function comparePlans({ plan: a, priority: p }: Ranked, { plan: b, priority: q }: Ranked): number {
  return comparePriority(p, q) || KIND_ORDER[a.kind] - KIND_ORDER[b.kind] || a.title.localeCompare(b.title) || a.id.localeCompare(b.id);
}

function planId(fingerprints: readonly string[]): string {
  return "fp-" + sha256([...fingerprints].sort().join("\n")).slice(0, 12);
}

function maxSeverity(findings: readonly Finding[]): Severity {
  let best: Severity = "info";
  for (const f of findings) if (SEVERITY_ORDER[f.severity] > SEVERITY_ORDER[best]) best = f.severity;
  return best;
}

function bareLocation(f: Finding): Location[] {
  if (!f.location) return [];
  const l: Location = { path: f.location.path };
  if (f.location.startLine !== undefined) l.startLine = f.location.startLine;
  if (f.location.endLine !== undefined) l.endLine = f.location.endLine;
  return [l];
}

function where(f: Finding): string {
  const p = findingPath(f) ?? "(unknown location)";
  const line = f.location?.startLine;
  return line !== undefined ? `${p}:${line}` : p;
}

function verifySteps(fingerprints: readonly string[]): string[] {
  return [
    `Re-scan and compare against the pinned baseline: bf verify --baseline <baseline.json> --pin <baseline resultSha256> ${fingerprints.map((f) => `--target ${f}`).join(" ")} --run-commands`,
    "The verdict must be \"verified\": every target fingerprint gone, no new finding at or above failOn, coverage not worse, verify commands passing.",
  ];
}

/** The lockfile and the manifests that change together with it. */
function lockAndManifests(manifest: string, root: string): string[] {
  const files = new Set([manifest]);
  for (const sib of SIBLING_MANIFESTS[manifest.slice(manifest.lastIndexOf("/") + 1)] ?? []) {
    const p = posixJoin(posixDirname(manifest), sib);
    if (exists(root, p)) files.add(p);
  }
  return [...files].sort();
}

/** Known malware. No version of the package is a remedy, and a clean lockfile does not undo an install. */
function removePlan(group: Finding[], root: string): FixPlan {
  const bad = group.filter(isMaliciousAdvisory);
  const pkg = bad[0]!.package!;
  const fps = [...new Set(group.map((f) => f.fingerprint))].sort();
  const { versions } = combineVersions(group);
  const affected = versions.map(({ targetVersion: _none, ...v }) => v);
  const chain = pkg.path && pkg.path.length > 1 ? ` (${pkg.path.join(" > ")})` : "";
  return {
    id: planId(fps),
    kind: "remove",
    title: `Remove ${pkg.name}, a known malicious package (${pkg.manifest})`,
    severity: maxSeverity(group),
    fingerprints: fps,
    ruleIds: [...new Set(group.map((f) => f.ruleId))].sort(),
    package: { ecosystem: pkg.ecosystem, name: pkg.name, manifest: pkg.manifest, currentVersions: affected.map((v) => v.version), versions: affected },
    locations: [{ path: pkg.manifest }],
    steps: [
      "Do not install this project's dependencies until the package is gone.",
      maliciousFix({ ...pkg, affected }).summary,
      `Remove it from the manifests, or remove or replace the dependency that brings it in${chain}, and let the package manager write the lockfile with lifecycle scripts off.`,
      "Find out where it was installed: developer machines, CI jobs, images and caches. Rebuild those instead of cleaning them.",
      "Rotate every credential that was readable there, and check the providers' access logs since the first install.",
    ],
    commands: [],
    workingDirectory: posixDirname(pkg.manifest),
    filesExpectedToChange: lockAndManifests(pkg.manifest, root),
    verification: [...verifySteps(fps), "A verified result covers the lockfile only. It says nothing about machines that installed the package."],
    automatable: false,
    requiresHuman: true,
    notes: ["No upgrade is proposed: another version of a package known to be hostile is not a fix, and bf fix skips it."],
  };
}

function upgradePlan(group: Finding[], root: string): FixPlan {
  const first = group[0]!;
  const pkg = first.package!;
  const fps = [...new Set(group.map((f) => f.fingerprint))].sort();
  const ruleIds = [...new Set(group.map((f) => f.ruleId))].sort();
  const { versions, missing, near } = combineVersions(group);
  const currentVersions = versions.map((v) => v.version);
  const targets = [...new Set(versions.flatMap((v) => (v.targetVersion === undefined ? [] : [v.targetVersion])))].sort((a, b) => safeCompare(pkg.ecosystem, a, b));
  const target = targets.at(-1);
  // One target for every copy reads as before; several are always spelled out.
  const several = targets.length > 1 || (target !== undefined && versions.some((v) => v.targetVersion === undefined));
  const moves = versions.filter((v) => v.targetVersion !== undefined).map((v) => `${v.version} to ${v.targetVersion}`).join(", ");
  const direct = versions.some((v) => v.direct === true) ? true : versions.every((v) => v.direct === false) ? false : undefined;
  const dir = posixDirname(pkg.manifest);
  const lockName = pkg.manifest.slice(pkg.manifest.lastIndexOf("/") + 1);
  const files = lockAndManifests(pkg.manifest, root);
  const notes: string[] = [];
  let commands: string[] = [];
  if (target !== undefined) {
    // The lockfile text is not at hand here; the scan's commands tell yarn berry from classic.
    const manager = group.some((f) => f.fix?.commands?.some((c) => c.startsWith("yarn up "))) ? "yarn-berry" : managerFor(pkg.manifest);
    if (manager && versions.length > 1) commands = combinedFix({ ...pkg, affected: versions }, manager).commands ?? [];
    else if (manager) {
      const ref = { ...pkg, version: versions[0]!.version };
      if (direct !== undefined) ref.direct = direct;
      else delete ref.direct;
      commands = upgradeCommands(ref, target, manager);
    }
    if (commands.length === 0 && several) notes.push("No single command moves every installed copy to its own target. Pin each release line separately, for example with one override per version, or run bf fix (npm and pnpm).");
    else if (commands.length === 0) notes.push(`No package manager command is known for ${lockName}; edit the manifest to require ${target} and regenerate the lockfile.`);
    if (near.length > 0) notes.push(`A smaller step clears part of this: ${near.join("; ")}.`);
    if (direct === false) notes.push(`${pkg.name} is a transitive dependency. If the update command does not reach ${several ? "a target" : target}, add an override or resolution for it, or upgrade the direct dependency that pulls it in${first.package?.path ? ` (${first.package.path.join(" > ")})` : ""}.`);
  }
  if (missing.length > 0) notes.push(`No fixed version is published for: ${[...new Set(missing.map((f) => f.ruleId))].join(", ")}. Consider replacing the package, or accept the risk with a reason and an expiry (a person must decide).`);
  const steps: string[] = [];
  if (target !== undefined) {
    steps.push(`Upgrade ${pkg.name} from ${several ? moves : `${currentVersions.join(", ")} to ${target}`} in ${pkg.manifest}${dir !== "." ? ` (run commands in ${dir})` : ""}.`);
    steps.push(commands.length > 0 ? "Run the commands below on a branch; do not edit the lockfile by hand." : "Work on a branch and let the package manager regenerate the lockfile; do not edit it by hand.");
    steps.push(`Check the diff touches only: ${files.join(", ")}.`);
    steps.push("Read the changelog between the current and target versions for breaking changes, then run the project's tests.");
  } else {
    steps.push(`No upgrade resolves every advisory on ${pkg.name}. Replace it or ask a person to accept the risk.`);
  }
  return {
    id: planId(fps),
    kind: "upgrade",
    title: target !== undefined ? `Upgrade ${pkg.name} ${several ? moves : `to ${target}`} (${pkg.manifest})` : `No fixed version for ${pkg.name} (${pkg.manifest})`,
    severity: maxSeverity(group),
    fingerprints: fps,
    ruleIds,
    package: { ecosystem: pkg.ecosystem, name: pkg.name, manifest: pkg.manifest, currentVersions, ...(target !== undefined ? { targetVersion: target } : {}), ...(direct !== undefined ? { direct } : {}), versions },
    locations: [{ path: pkg.manifest }],
    steps,
    commands,
    workingDirectory: dir,
    filesExpectedToChange: files,
    verification: verifySteps(fps),
    automatable: target !== undefined && missing.length === 0 && commands.length > 0,
    requiresHuman: target === undefined || missing.length > 0,
    notes,
  };
}

/**
 * Every installed version the group covers, each with the target that clears
 * all of the group's advisories on it. `missing` are the findings with no fix
 * for at least one of their versions. `near` names what a smaller upgrade
 * would clear when only some advisories ask for the highest target.
 */
function combineVersions(group: readonly Finding[]): { versions: AffectedVersion[]; missing: Finding[]; near: string[] } {
  const eco = group[0]!.package!.ecosystem;
  const byVersion = new Map<string, AffectedVersion>();
  const wanted = new Map<string, Map<string, string[]>>();
  const missing: Finding[] = [];
  for (const f of group) {
    const pkg = f.package!;
    let gap = false;
    for (const a of affectedVersions(pkg)) {
      // Results that predate per-version targets carry the target on the finding.
      const target = a.targetVersion ?? (pkg.affected === undefined ? f.fix?.targetVersion : undefined);
      const v = byVersion.get(a.version) ?? { version: a.version };
      byVersion.set(a.version, v);
      if (v.path === undefined && a.path !== undefined) v.path = a.path;
      if (a.direct === true || v.direct === undefined) {
        if (a.direct !== undefined) v.direct = a.direct;
      }
      if (target === undefined) gap = true;
      else {
        if (v.targetVersion === undefined || safeCompare(eco, target, v.targetVersion) > 0) v.targetVersion = target;
        const w = wanted.get(a.version) ?? new Map<string, string[]>();
        w.set(target, [...(w.get(target) ?? []), f.ruleId]);
        wanted.set(a.version, w);
      }
    }
    if (gap) missing.push(f);
  }
  const near: string[] = [];
  for (const [version, w] of wanted) {
    const steps = [...w].sort(([a], [b]) => safeCompare(eco, a, b)).slice(0, -1);
    for (const [target, ids] of steps) near.push(`${version} to ${target} fixes ${ids.sort().join(", ")}`);
  }
  return { versions: [...byVersion.values()].sort((a, b) => safeCompare(eco, a.version, b.version)), missing, near };
}

function safeCompare(ecosystem: string, a: string, b: string): number {
  try {
    return compareVersions(ecosystem, a, b);
  } catch {
    return a.localeCompare(b);
  }
}

function secretPlan(f: Finding): FixPlan {
  const path = findingPath(f) ?? "";
  return {
    id: planId([f.fingerprint]),
    kind: "rotate-secret",
    title: `Rotate the secret found by ${f.ruleId} at ${where(f)}`,
    severity: f.severity,
    fingerprints: [f.fingerprint],
    ruleIds: [f.ruleId],
    locations: bareLocation(f),
    steps: [
      "A person must revoke or rotate this credential at the provider that issued it. Removing it from the code does not make it safe: assume it was copied as soon as it was committed or pushed.",
      `Remove the value from ${where(f)} and read it from the environment or a secret manager instead (for example process.env, os.environ, or the CI secret store).`,
      "Add the variable name (never the value) to the example environment file or the README so others know it is required.",
      "If the value was committed, purge it from history with a history rewrite tool (for example git filter-repo) and coordinate a force push with the repository owner. Rotation is still required: forks, clones and caches keep the old history.",
      "Check the provider's access logs for use of the credential since it was exposed.",
    ],
    commands: [],
    workingDirectory: ".",
    filesExpectedToChange: path ? [path] : [],
    verification: [...verifySteps([f.fingerprint]), "A person confirms the credential was rotated at the provider; the scan cannot prove that."],
    automatable: false,
    requiresHuman: true,
    notes: ["Never paste the secret value into a chat, an issue, a commit message or a log."],
  };
}

function editPlan(f: Finding): FixPlan {
  const path = findingPath(f);
  const remediation = f.fix?.summary ?? f.description;
  return {
    id: planId([f.fingerprint]),
    kind: "edit",
    title: `${f.ruleId} at ${where(f)}`,
    severity: f.severity,
    fingerprints: [f.fingerprint],
    ruleIds: [f.ruleId],
    locations: bareLocation(f),
    steps: [
      `Open ${where(f)}.`,
      `Apply the remediation: ${remediation}`,
      "Change only what the remediation needs. Do not add a bf-ignore comment or a policy ignore to make the finding go away.",
      "Add or update a test that covers the changed behaviour.",
    ],
    commands: f.fix?.commands ? [...f.fix.commands] : [],
    workingDirectory: ".",
    filesExpectedToChange: path ? [path] : [],
    verification: verifySteps([f.fingerprint]),
    automatable: f.fix?.automatable ?? false,
    requiresHuman: false,
    notes: f.confidence < 0.6 ? [`Confidence ${f.confidence}: confirm this is a real problem before changing code. If it is not, a person can accept it with bf ignore and a reason.`] : [],
  };
}

function licensePlan(f: Finding): FixPlan {
  const pkg = f.package;
  const path = findingPath(f);
  return {
    id: planId([f.fingerprint]),
    kind: "replace-license",
    title: pkg ? `License of ${pkg.name} (${pkg.license ?? "unknown"}): ${f.ruleId}` : `${f.ruleId} at ${where(f)}`,
    severity: f.severity,
    fingerprints: [f.fingerprint],
    ruleIds: [f.ruleId],
    locations: path ? [{ path }] : [],
    steps: [
      f.fix?.summary ?? "Replace the dependency with one under an allowed license, or remove it.",
      "If the license is acceptable for this project, a person (not an agent) updates licenses.allow or licenses.deny in .blackfortress.json with the reason recorded in the pull request.",
    ],
    commands: [],
    workingDirectory: ".",
    filesExpectedToChange: path ? [path] : [],
    verification: verifySteps([f.fingerprint]),
    automatable: false,
    requiresHuman: true,
    notes: [],
  };
}

function policyPlan(f: Finding): FixPlan {
  return {
    id: planId([f.fingerprint]),
    kind: "policy",
    title: `${f.ruleId}: ${f.title}`,
    severity: f.severity,
    fingerprints: [f.fingerprint],
    ruleIds: [f.ruleId],
    locations: [{ path: POLICY_FILE }],
    steps: [
      "An ignore in .blackfortress.json expired or lasts too long. Fix the findings it covered, or have a person renew it with a fresh reason and an expiry within 365 days.",
    ],
    commands: [],
    workingDirectory: ".",
    filesExpectedToChange: [POLICY_FILE],
    verification: verifySteps([f.fingerprint]),
    automatable: false,
    requiresHuman: true,
    notes: [],
  };
}
