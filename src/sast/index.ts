// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// The built-in code scanner (SAST): line rules with CWE ids for JavaScript
// and TypeScript, Python, Go, Ruby, PHP, Java and shell.

import type { Finding, ScanContext, Scanner, ScannerOutput, UnreadFile } from "../model.js";
import { detectLanguage } from "./language.js";
import { scanCode, skippedLines } from "./engine.js";

export { scanCode, scanCodeAs, skippedLines, SAST_SOURCE, MAX_LINE_LENGTH } from "./engine.js";
export { CODE_RULES } from "./rules.js";
export { detectLanguage, type SastLanguage } from "./language.js";
export type { Adjustment, CodeRule, MatchContext, NearCondition } from "./rule.js";

export const SAST_VERSION = "0.2.0";

export const sastScanner: Scanner = {
  id: "sast",
  version: SAST_VERSION,
  async run(ctx: ScanContext): Promise<ScannerOutput> {
    const started = Date.now();
    const findings: Finding[] = [];
    let examined = 0;
    const errors: string[] = [];
    const incompleteFiles: UnreadFile[] = [];
    for (const file of ctx.files) {
      const byName = detectLanguage(file.path);
      const extless = !/\.[^/]+$/.test(file.path);
      if (!byName && !extless) continue;
      let text: string;
      try {
        text = file.read();
      } catch (e) {
        errors.push(`${file.path}: ${(e as Error).message}`);
        continue;
      }
      const out = scanCode(file.path, text);
      if (byName || out.length > 0 || detectLanguage(file.path, text.slice(0, 200).split("\n", 1)[0])) examined++;
      findings.push(...out);
      const skipped = skippedLines(file.path, text);
      if (skipped !== null) incompleteFiles.push({ path: file.path, reason: "lines too long for code rules", sha256: skipped });
    }
    for (const e of errors) ctx.log(`sast: could not read ${e}`);
    return {
      findings,
      coverage: {
        scanner: "sast",
        status: errors.length > 0 ? "partial" : "ran",
        detail: errors.length > 0 ? `${errors.length} file(s) could not be read` : undefined,
        ...(incompleteFiles.length > 0 ? { incompleteFiles } : {}),
        filesExamined: examined,
        durationMs: Date.now() - started,
      },
    };
  },
};
