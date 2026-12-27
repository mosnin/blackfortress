// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// What can be said about a finding that a scan does not report any more. The
// one rule of `bf verify`, `bf fix`, `bf routine` and `bf fleet run`, for
// scans that did examine the place (see settled() in util.ts).
//
// "fixed" has to be shown: the lockfile was read, has the package in a version
// the same rule does not report, and installs that version. For everything
// else the scan is evidence and no proof, so the word is smaller.

import { affectedVersions, type Finding, type ScanResult } from "../model.js";
import { WRONG_DOWNLOAD_RULE_ID } from "../sca/download.js";

export type GoneOutcome = "fixed" | "no-longer-reported" | "unconfirmed";

export interface Gone {
  outcome: GoneOutcome;
  /** Why it is not "fixed". */
  why?: string;
  /** What was reported is still there as it was, so the report did not end by a repair. */
  untouched?: true;
}

export type GoneFinding = Pick<Finding, "kind" | "ruleId" | "source" | "package">;
export type ScanNow = Pick<ScanResult, "packages" | "findings" | "coverage">;

/** `standing`: why nothing is known about the reported line, or that it still stands; from standingLines. */
export function judgeGone(f: GoneFinding, now: ScanNow, standing?: string): Gone {
  if (standing !== undefined) return { outcome: "unconfirmed", why: standing, untouched: true };
  const small = (why: string): Gone => ({ outcome: "no-longer-reported", why });
  const p = f.package;
  if (!p || (f.kind !== "dependency" && f.kind !== "license")) return small("nothing shows that the problem is gone");

  const wrong = f.ruleId === WRONG_DOWNLOAD_RULE_ID;
  if (!wrong && now.findings.some((x) => x.ruleId === WRONG_DOWNLOAD_RULE_ID && !x.suppressed && x.package?.manifest === p.manifest && x.package.name === p.name)) {
    return { outcome: "unconfirmed", why: `the entry of ${p.name} in ${p.manifest} downloads something else than it states` };
  }
  const here = now.packages.filter((x) => x.manifest === p.manifest && x.ecosystem === p.ecosystem && x.name === p.name);
  const had = new Set(affectedVersions(p).map((v) => v.version));
  const still = wrong ? undefined : here.find((x) => had.has(x.version));
  if (still) return { ...small(`${p.name} ${still.version} is still installed`), untouched: true };
  // Another scanner found it, and its silence is not in the coverage this is judged by.
  if (f.kind === "dependency" && !f.source.split(",").includes("bf-sca")) return small(`${f.source} found it, and only the built-in scanner shows what is installed`);
  if (here.length === 0) return small(`${p.name} is not in ${p.manifest} any more, and nothing says what took its place`);
  if (f.kind === "license") return small("a license that is not reported is not shown to be allowed");
  if (now.coverage.some((c) => (c.notCompared ?? []).some((x) => x.path === p.manifest && x.name === p.name))) return small(`${p.name} comes from an address that no advisory is compared with`);
  if (here.every((x) => x.conditional)) return small(`${p.manifest} pins ${p.name} only for some environments`);
  if (p.ecosystem === "Packagist") return small("composer.lock names a commit to install, and nothing shows which version that is");
  return { outcome: "fixed" };
}
