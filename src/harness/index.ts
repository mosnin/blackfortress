// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// The meta-harness: fix plans, fix verification with evidence, routine runs,
// agent installation, risk acceptance and the pre-write secret hook.

export { planFixes } from "./plan.js";
export { verifyFix, loadScanResult, matchesProtected, protectGlobsFromPolicyText, DEFAULT_PROTECTED_GLOBS } from "./verify.js";
export { runRoutine, listHistory, loadPreviousEntry, newlyPublishedAdvisories, entryFileName, routineMarkdown, HISTORY_DIR, ROUTINE_MD, ROUTINE_SCHEMA } from "./routine.js";
export type { HistoryEntry } from "./routine.js";
export { installAgent, mergeMcpConfig, mergeClaudeHook, upsertMarkedSection, resolveServerCommand, defaultPackageRoot, MCP_SERVER_NAME, AGENTS_START, AGENTS_END, HOOK_MATCHER } from "./install.js";
export { addIgnore, validateIgnoreRule, MAX_IGNORE_DAYS } from "./ignore.js";
export { hookCheck, toClaudeHookOutput, WRITE_TOOLS } from "./hook.js";
export { writeEvidence, evidenceMarkdown, nextEvidenceNumber, EVIDENCE_DIR, EVIDENCE_SCHEMA } from "./evidence.js";
export type { EvidenceDocument } from "./evidence.js";
export { runPolicyCommand, safeTail, DEFAULT_COMMAND_TIMEOUT_MS } from "./commands.js";
export { documentHashValid, sealDocument, gitHead } from "./util.js";
export { HarnessInputError } from "./errors.js";
export type * from "./types.js";
