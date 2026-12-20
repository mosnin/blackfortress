// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// Fix plans. Turns the active findings of a scan into ordered, reviewable
// work items: one upgrade per package and manifest, one rotation per exposed
// secret, one edit per code or configuration finding. Plans are proposals;
// nothing here changes a file.

import { sha256 } from "../hash.js";
import { SEVERITY_ORDER, type Finding, type Location, type ScanResult, type Severity } from "../model.js";
import { POLICY_FILE } from "../policy.js";
import { compareVersions } from "../sca/version.js";
import { managerFor, upgradeCommands } from "../sca/fix.js";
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
  "composer.lock": ["composer.json"],
};

const KIND_ORDER: Record<FixPlan["kind"], number> = { "rotate-secret": 0, upgrade: 1, edit: 2, "replace-license": 3, policy: 4 };

/**
 * Builds fix plans for every active (not suppressed) finding in `result`.
 * `root` is used only to check which sibling manifests exist, so the list of
 * files expected to change is accurate.
 */
export function planFixes(result: ScanResult, root: string): FixPlan[] {
  const active = result.findings.filter((f) => !f.suppressed);
  const plans: FixPlan[] = [];
  const byPackage = new Map<string, Finding[]>();
  for (const f of active) {
    if (f.kind === "dependency" && f.package) {
      const key = `${f.package.manifest}\u0000${f.package.ecosystem}\u0000${f.package.name}`;
      const list = byPackage.get(key) ?? [];
      list.push(f);
      byPackage.set(key, list);
    } else if (f.kind === "secret") plans.push(secretPlan(f));
    else if (f.kind === "license") plans.push(licensePlan(f));
    else if (f.kind === "policy") plans.push(policyPlan(f));
    else plans.push(editPlan(f));
  }
  for (const group of byPackage.values()) plans.push(upgradePlan(group, root));
  return plans.sort(comparePlans);
}

function comparePlans(a: FixPlan, b: FixPlan): number {
  return SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity] || KIND_ORDER[a.kind] - KIND_ORDER[b.kind] || a.title.localeCompare(b.title) || a.id.localeCompare(b.id);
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

function upgradePlan(group: Finding[], root: string): FixPlan {
  const first = group[0]!;
  const pkg = first.package!;
  const fps = [...new Set(group.map((f) => f.fingerprint))].sort();
  const ruleIds = [...new Set(group.map((f) => f.ruleId))].sort();
  const currentVersions = [...new Set(group.map((f) => f.package!.version))].sort((a, b) => safeCompare(pkg.ecosystem, a, b));
  const missing = group.filter((f) => !f.fix?.targetVersion);
  let target: string | undefined;
  for (const f of group) {
    const t = f.fix?.targetVersion;
    if (t && (target === undefined || safeCompare(pkg.ecosystem, t, target) > 0)) target = t;
  }
  const direct = group.some((f) => f.package?.direct === true) ? true : group.every((f) => f.package?.direct === false) ? false : undefined;
  const dir = posixDirname(pkg.manifest);
  const lockName = pkg.manifest.slice(pkg.manifest.lastIndexOf("/") + 1);
  const files = new Set<string>([pkg.manifest]);
  for (const sib of SIBLING_MANIFESTS[lockName] ?? []) {
    const p = posixJoin(dir, sib);
    if (exists(root, p)) files.add(p);
  }
  const notes: string[] = [];
  let commands: string[] = [];
  if (target !== undefined) {
    const ref = { ...pkg, version: currentVersions[currentVersions.length - 1] ?? pkg.version };
    if (direct !== undefined) ref.direct = direct;
    else delete ref.direct;
    commands = managerFor(pkg.manifest) ? upgradeCommands(ref, target) : [];
    if (commands.length === 0) notes.push(`No package manager command is known for ${lockName}; edit the manifest to require ${target} and regenerate the lockfile.`);
    if (direct === false) notes.push(`${pkg.name} is a transitive dependency. If the update command does not reach ${target}, add an override or resolution for it, or upgrade the direct dependency that pulls it in${first.package?.path ? ` (${first.package.path.join(" > ")})` : ""}.`);
  }
  if (missing.length > 0) notes.push(`No fixed version is published for: ${[...new Set(missing.map((f) => f.ruleId))].join(", ")}. Consider replacing the package, or accept the risk with a reason and an expiry (a person must decide).`);
  const steps: string[] = [];
  if (target !== undefined) {
    steps.push(`Upgrade ${pkg.name} from ${currentVersions.join(", ")} to ${target} in ${pkg.manifest}${dir !== "." ? ` (run commands in ${dir})` : ""}.`);
    steps.push("Run the commands below on a branch; do not edit the lockfile by hand.");
    steps.push(`Check the diff touches only: ${[...files].sort().join(", ")}.`);
    steps.push("Read the changelog between the current and target versions for breaking changes, then run the project's tests.");
  } else {
    steps.push(`No upgrade resolves every advisory on ${pkg.name}. Replace it or ask a person to accept the risk.`);
  }
  return {
    id: planId(fps),
    kind: "upgrade",
    title: target !== undefined ? `Upgrade ${pkg.name} to ${target} (${pkg.manifest})` : `No fixed version for ${pkg.name} (${pkg.manifest})`,
    severity: maxSeverity(group),
    fingerprints: fps,
    ruleIds,
    package: { ecosystem: pkg.ecosystem, name: pkg.name, manifest: pkg.manifest, currentVersions, ...(target !== undefined ? { targetVersion: target } : {}), ...(direct !== undefined ? { direct } : {}) },
    locations: [{ path: pkg.manifest }],
    steps,
    commands,
    workingDirectory: dir,
    filesExpectedToChange: [...files].sort(),
    verification: verifySteps(fps),
    automatable: target !== undefined && missing.length === 0 && commands.length > 0,
    requiresHuman: target === undefined || missing.length > 0,
    notes,
  };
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
