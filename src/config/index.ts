// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// The configuration scanner: routes each file to the checks for its type.

import { SEVERITY_ORDER, type Finding, type ScanContext, type Scanner, type ScannerOutput, type SourceFile, type UnreadFile } from "../model.js";
import { sha256 } from "../hash.js";
import type { Hit } from "./rule.js";
import { toFinding } from "./rule.js";
import { readText } from "../rules/words.js";
import { checkDockerfile, isDockerfilePath } from "./dockerfile.js";
import { checkWorkflow, isWorkflowPath } from "./actions.js";
import { checkKubernetes, isTemplatedManifest } from "./kubernetes.js";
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
      if (!isManifest(text)) return [];
      hits = checkKubernetes(text);
      break;
  }
  if (hits.length === 0) return [];
  const words = readText(text);
  const seen = new Map<string, Finding>();
  const known = new Map<string, Set<number | undefined>>();
  for (const h of hits) {
    const f = toFinding(path, h, words);
    const first = seen.get(f.fingerprint);
    if (!first) {
      seen.set(f.fingerprint, f);
      continue;
    }
    // The same problem again: one finding, every line. The worst rating counts.
    if (SEVERITY_ORDER[f.severity] > SEVERITY_ORDER[first.severity]) first.severity = f.severity;
    const lines = known.get(f.fingerprint) ?? new Set([first.location!.startLine]);
    known.set(f.fingerprint, lines);
    if (lines.has(h.line)) continue;
    lines.add(h.line);
    (first.otherLocations ??= []).push({ path, startLine: h.line });
  }
  return [...seen.values()];
}

const isManifest = (text: string): boolean => ["apiVersion", "kind"].every((key) => new RegExp(`^[ \\t{"',-]*${key}["']?[ \\t]*:`, "m").test(text));

/** What of a file is not checked: in a template, the rules about a setting that is missing. */
function unchecked(path: string, text: string): UnreadFile | null {
  if (classifyConfigPath(path) !== "kubernetes" || !isManifest(text) || !isTemplatedManifest(text)) return null;
  const reason = "a template, so settings that are missing in it are not reported";
  // It is the same part in every template, whatever else changes in the file.
  return { path, reason, sha256: sha256(reason) };
}

export const configScanner: Scanner = {
  id: "config",
  version: CONFIG_SCANNER_VERSION,
  async run(ctx: ScanContext): Promise<ScannerOutput> {
    const started = Date.now();
    const findings: Finding[] = [];
    let examined = 0;
    const failures: string[] = [];
    const incompleteFiles: UnreadFile[] = [];
    for (const file of ctx.files) {
      if (!classifyConfigPath(file.path)) continue;
      examined++;
      const text = safeRead(file, failures, ctx);
      if (text === undefined) continue;
      try {
        findings.push(...checkConfigFile(file.path, text));
        const left = unchecked(file.path, text);
        if (left) incompleteFiles.push(left);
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
        ...(incompleteFiles.length > 0 ? { incompleteFiles } : {}),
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
