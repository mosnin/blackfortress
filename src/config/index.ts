// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// The configuration scanner: routes each file to the checks for its type.

import { SEVERITY_ORDER, type Finding, type ScanContext, type Scanner, type ScannerOutput, type SourceFile } from "../model.js";
import type { Hit } from "./rule.js";
import { toFinding } from "./rule.js";
import { checkDockerfile, isDockerfilePath } from "./dockerfile.js";
import { checkWorkflow, isWorkflowPath } from "./actions.js";
import { checkKubernetes } from "./kubernetes.js";
import { checkTerraform } from "./terraform.js";
import { checkCompose, isComposePath } from "./compose.js";
import { checkCredFile, credFileKind } from "./credfiles.js";

export const CONFIG_SCANNER_VERSION = "0.1.0";

export type ConfigFileType = "dockerfile" | "workflow" | "compose" | "kubernetes" | "terraform" | "credentials";

/** Decides which checks apply to a path. Kubernetes candidates are confirmed by content. */
export function classifyConfigPath(path: string): ConfigFileType | undefined {
  if (credFileKind(path)) return "credentials";
  if (isDockerfilePath(path)) return "dockerfile";
  if (isWorkflowPath(path)) return "workflow";
  if (isComposePath(path)) return "compose";
  if (/\.tf$/i.test(path)) return "terraform";
  if (/\.ya?ml$/i.test(path)) return "kubernetes";
  return undefined;
}

/** Runs the checks for one file and returns findings. Exposed for tests and the harness. */
export function checkConfigFile(path: string, text: string): Finding[] {
  const type = classifyConfigPath(path);
  if (!type) return [];
  let hits: Hit[] = [];
  switch (type) {
    case "credentials":
      hits = checkCredFile(credFileKind(path)!, text);
      break;
    case "dockerfile":
      hits = checkDockerfile(text);
      break;
    case "workflow":
      hits = checkWorkflow(text);
      break;
    case "compose":
      hits = checkCompose(text);
      break;
    case "terraform":
      hits = checkTerraform(text);
      break;
    case "kubernetes":
      if (!/^\s*apiVersion\s*:/m.test(text) || !/^\s*kind\s*:/m.test(text)) return [];
      hits = checkKubernetes(text);
      break;
  }
  const seen = new Map<string, Finding>();
  for (const h of hits) {
    const f = toFinding(path, h);
    const first = seen.get(f.fingerprint);
    if (!first) {
      seen.set(f.fingerprint, f);
      continue;
    }
    // The same problem again: one finding, every line. The worst rating counts.
    if (SEVERITY_ORDER[f.severity] > SEVERITY_ORDER[first.severity]) first.severity = f.severity;
    const others = first.otherLocations ?? [];
    if ([first.location!, ...others].some((l) => l.startLine === h.line)) continue;
    first.otherLocations = [...others, { path, startLine: h.line }];
  }
  return [...seen.values()];
}

export const configScanner: Scanner = {
  id: "config",
  version: CONFIG_SCANNER_VERSION,
  async run(ctx: ScanContext): Promise<ScannerOutput> {
    const started = Date.now();
    const findings: Finding[] = [];
    let examined = 0;
    const failures: string[] = [];
    for (const file of ctx.files) {
      if (!classifyConfigPath(file.path)) continue;
      examined++;
      const text = safeRead(file, failures, ctx);
      if (text === undefined) continue;
      try {
        findings.push(...checkConfigFile(file.path, text));
      } catch (e) {
        failures.push(file.path);
        ctx.log(`config: could not check ${file.path}: ${(e as Error).message}`);
      }
    }
    return {
      findings,
      coverage: {
        scanner: "config",
        status: failures.length > 0 ? "partial" : "ran",
        detail: failures.length > 0 ? `${examined} configuration files examined, ${failures.length} could not be checked: ${failures.slice(0, 5).join(", ")}` : `${examined} configuration files examined`,
        filesExamined: examined,
        durationMs: Date.now() - started,
      },
    };
  },
};

function safeRead(file: SourceFile, failures: string[], ctx: ScanContext): string | undefined {
  try {
    return file.read();
  } catch (e) {
    failures.push(file.path);
    ctx.log(`config: could not read ${file.path}: ${(e as Error).message}`);
    return undefined;
  }
}
