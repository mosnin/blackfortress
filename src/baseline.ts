// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// Baseline comparison between two scans, by fingerprint. Line numbers and
// run times never affect the outcome because fingerprints exclude them.

import { canonicalJson, sha256 } from "./hash.js";
import type { Finding, ScanResult } from "./model.js";

export interface ScanDiff {
  /** In `after` only, and not previously recorded as fixed. */
  added: Finding[];
  /** In `before` only. */
  fixed: Finding[];
  /** In both (the `after` copy). */
  unchanged: Finding[];
  /** In `after` only, but recorded as fixed in the supplied history. */
  regressed: Finding[];
}

/**
 * Compares two scans by fingerprint. `fixedHistory` lists fingerprints that
 * an earlier comparison or fix verification recorded as fixed; such a
 * fingerprint reappearing is a regression rather than a new finding.
 */
export function compareScans(before: ScanResult, after: ScanResult, fixedHistory: Iterable<string> = []): ScanDiff {
  const beforeFps = new Set(before.findings.map((f) => f.fingerprint));
  const afterFps = new Set(after.findings.map((f) => f.fingerprint));
  const history = new Set(fixedHistory);
  const diff: ScanDiff = { added: [], fixed: [], unchanged: [], regressed: [] };
  const seen = new Set<string>();
  for (const f of after.findings) {
    if (seen.has(f.fingerprint)) continue;
    seen.add(f.fingerprint);
    if (beforeFps.has(f.fingerprint)) diff.unchanged.push(f);
    else if (history.has(f.fingerprint)) diff.regressed.push(f);
    else diff.added.push(f);
  }
  const seenBefore = new Set<string>();
  for (const f of before.findings) {
    if (seenBefore.has(f.fingerprint)) continue;
    seenBefore.add(f.fingerprint);
    if (!afterFps.has(f.fingerprint)) diff.fixed.push(f);
  }
  return diff;
}

/**
 * Returns a copy of `result` with `Finding.status` set against `previous`
 * ("existing" when the fingerprint was there, "regressed" when it is listed
 * in `fixedHistory`, else "new"), and `resultSha256` recomputed.
 */
export function markStatus(result: ScanResult, previous: ScanResult | null | undefined, fixedHistory: Iterable<string> = []): ScanResult {
  const prev = new Set((previous?.findings ?? []).map((f) => f.fingerprint));
  const history = new Set(fixedHistory);
  const findings = result.findings.map((f): Finding => {
    const status: Finding["status"] = prev.has(f.fingerprint) ? "existing" : history.has(f.fingerprint) ? "regressed" : "new";
    return { ...f, status };
  });
  return sealResult({ ...result, findings });
}

/** sha256 of the canonical JSON of `result` with `resultSha256` set to "". */
export function computeResultSha256(result: ScanResult): string {
  return sha256(canonicalJson({ ...result, resultSha256: "" }));
}

/** Returns a copy of `result` with a fresh `resultSha256`. */
export function sealResult(result: ScanResult): ScanResult {
  const copy: ScanResult = { ...result, resultSha256: "" };
  copy.resultSha256 = computeResultSha256(copy);
  return copy;
}
