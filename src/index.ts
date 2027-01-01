// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// Library entry point.

export * from "./model.js";
export { VERSION } from "./version.js";
export { runScan, runScanners, computeVerdict, summarize, ScanInputError } from "./scan.js";
export type { ScanErrorCode, ScanHooks, LicenseScanFn, ScannerRun } from "./scan.js";
export { compareScans, markStatus, computeResultSha256, sealResult } from "./baseline.js";
export type { ScanDiff } from "./baseline.js";
export { discoverFiles, isLockfileName } from "./discover.js";
export { loadPolicy, validatePolicy, applyPolicy, globToRegExp, PolicyError, DEFAULT_POLICY, POLICY_FILE } from "./policy.js";
export type { Policy, IgnoreRule } from "./policy.js";
export { fingerprint } from "./fingerprint.js";
export type { FingerprintParts } from "./fingerprint.js";
export { sha256, canonicalJson } from "./hash.js";
export { toSarif, toCycloneDx, toMarkdown } from "./report/index.js";
