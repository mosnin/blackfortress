// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// The built-in secrets scanner. It never stores a secret: snippets are
// redacted and the fingerprint hashes the value.

import type { Finding, ScanContext, Scanner, ScannerOutput, UnreadFile } from "../model.js";
import { scanSecrets, skippedLines } from "./scan.js";

export { scanSecrets, skippedLines, redactSecretsInText, SECRETS_SOURCE, GENERIC_MAX_LINE } from "./scan.js";
export { SECRET_RULES, PLACEHOLDER_MARKERS, looksLikePlaceholder, genericValueLooksSecret, vendorValueLooksReal, KNOWN_EXAMPLE_VALUES, looksLikeReference, type Assessment, type SecretRule, type RuleContext } from "./rules.js";
export { redact, redactSpans, REDACTION_MARK, type Span } from "./redact.js";
export { analyzeShape, isHumanWritten, isSyntheticBody, pemKeyBody } from "./shape.js";
export { shannonEntropy } from "./entropy.js";

export const SECRETS_VERSION = "0.2.0";

export const secretsScanner: Scanner = {
  id: "secrets",
  version: SECRETS_VERSION,
  async run(ctx: ScanContext): Promise<ScannerOutput> {
    const started = Date.now();
    const findings: Finding[] = [];
    const errors: string[] = [];
    const incompleteFiles: UnreadFile[] = [];
    let examined = 0;
    for (const file of ctx.files) {
      let text: string;
      try {
        text = file.read();
      } catch (e) {
        errors.push(`${file.path}: ${(e as Error).message}`);
        continue;
      }
      examined++;
      findings.push(...scanSecrets(file.path, text));
      const skipped = skippedLines(file.path, text);
      if (skipped !== null) incompleteFiles.push({ path: file.path, reason: "lines too long for the generic rules", sha256: skipped });
    }
    for (const e of errors) ctx.log(`secrets: could not read ${e}`);
    return {
      findings,
      coverage: {
        scanner: "secrets",
        status: errors.length > 0 ? "partial" : "ran",
        detail: errors.length > 0 ? `${errors.length} file(s) could not be read` : undefined,
        ...(incompleteFiles.length > 0 ? { incompleteFiles } : {}),
        filesExamined: examined,
        durationMs: Date.now() - started,
      },
    };
  },
};
