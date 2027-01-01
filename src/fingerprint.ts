// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// Fingerprints identify "the same problem" across scans so that baselines,
// ignores and fix verification survive unrelated edits. They never include
// line numbers, timestamps or run ids.

import { sha256 } from "./hash.js";
import type { FindingKind } from "./model.js";

export interface FingerprintParts {
  kind: FindingKind;
  ruleId: string;
  /** File path for content findings, manifest path for dependency findings. */
  path?: string;
  /** For dependencies: ecosystem/name (no version, so an upgrade that still matches stays the same finding). */
  packageKey?: string;
  /** Whitespace-normalized matched text. For secrets pass the secret value itself: it is hashed, never stored. */
  matched?: string;
}

export function fingerprint(p: FingerprintParts): string {
  const matched = p.matched === undefined ? "" : sha256(p.matched.replace(/\s+/g, " ").trim());
  return "bf1:" + sha256([p.kind, p.ruleId, p.path ?? "", p.packageKey ?? "", matched].join("\u0000")).slice(0, 32);
}
