// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// Optional external scanners. Only tools found on PATH are returned; each
// adapter is a Scanner whose findings carry `source` set to the tool name.

import type { Scanner } from "../model.js";
import { which } from "./which.js";
import { osvScannerAdapter } from "./osv-scanner.js";
import { gitleaksAdapter } from "./gitleaks.js";
import { opengrepAdapter } from "./opengrep.js";

export { which } from "./which.js";
export { runTool, probeTool, parseVersion, TOOL_TIMEOUT_MS, TOOL_MAX_BUFFER } from "./exec.js";
export type { ToolRun, ToolRunOptions } from "./exec.js";
export { parseOsvScannerJson, osvScannerAdapter, fixedVersionFor, OSV_SCANNER_SOURCE } from "./osv-scanner.js";
export { parseGitleaksJson, gitleaksAdapter, gitleaksArgs, gitleaksHasDir, GITLEAKS_SOURCE } from "./gitleaks.js";
export { parseOpengrepJson, opengrepAdapter, opengrepArgs, LOCAL_RULES_DIR } from "./opengrep.js";

/** Note shown when semgrep is enabled: only local rule files are used, never the registry. */
export const SEMGREP_NOTE =
  "semgrep is enabled by BF_ALLOW_SEMGREP=1. BlackFortress passes only the local .blackfortress/rules directory; registry rule packs (auto, p/, r/) must not be used because of their license terms.";

export interface DetectOptions {
  env?: NodeJS.ProcessEnv;
  /** Receives informational notes, such as the semgrep notice. */
  log?: (message: string) => void;
}

/** Finds supported external scanners on PATH and returns an adapter for each. */
export function detectExternalScanners(opts: DetectOptions = {}): Scanner[] {
  const env = opts.env ?? process.env;
  const out: Scanner[] = [];
  const osv = which("osv-scanner", env);
  if (osv) out.push(osvScannerAdapter(osv));
  const gitleaks = which("gitleaks", env);
  if (gitleaks) out.push(gitleaksAdapter(gitleaks));
  const opengrep = which("opengrep", env);
  if (opengrep) out.push(opengrepAdapter(opengrep, "opengrep"));
  if (env.BF_ALLOW_SEMGREP === "1") {
    const semgrep = which("semgrep", env);
    if (semgrep) {
      opts.log?.(SEMGREP_NOTE);
      out.push(opengrepAdapter(semgrep, "semgrep"));
    }
  }
  return out;
}
