// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// Claude Code PreToolUse hook. Reads the hook JSON (tool_name, tool_input),
// scans the text a Write, Edit, MultiEdit or NotebookEdit would put on disk with the
// secret rules, and answers deny, ask or allow. The reason names the rule
// and the line, never the value. Malformed input for a file-writing tool is
// denied (fail closed); every other tool is allowed.

import { severityAtLeast, type Finding } from "../model.js";
import { isExamplePath, isLockfile, isMinifiedName, isTestPath } from "../rules/paths.js";
import { scanSecrets } from "../secrets/index.js";
import type { HookDecision, HookFindingRef } from "./types.js";

export const WRITE_TOOLS: ReadonlySet<string> = new Set(["Write", "Edit", "MultiEdit", "NotebookEdit"]);
const MAX_SCAN_CHARS = 8 * 1024 * 1024;
const MAX_PATH_SHOWN = 200;

interface Piece {
  label: string;
  text: string;
}

function str(v: unknown): string | null {
  return typeof v === "string" ? v : null;
}

function safePath(p: string): string {
  const one = p.replace(/[\u0000-\u001f\u007f]/g, "?");
  return one.length > MAX_PATH_SHOWN ? "..." + one.slice(one.length - MAX_PATH_SHOWN) : one;
}

/** The new text a write tool would produce, or null when the input does not have the expected shape. */
function piecesFor(tool: string, input: Record<string, unknown>): Piece[] | null {
  if (tool === "Write") {
    const content = str(input["content"]);
    return content === null ? null : [{ label: "the new file", text: content }];
  }
  if (tool === "Edit") {
    const s = str(input["new_string"]);
    return s === null ? null : [{ label: "the replacement text", text: s }];
  }
  if (tool === "NotebookEdit") {
    // Deleting a cell writes no new text.
    if (input["edit_mode"] === "delete") return [];
    const s = str(input["new_source"]);
    return s === null ? null : [{ label: "the notebook cell", text: s }];
  }
  const edits = input["edits"];
  if (!Array.isArray(edits)) return null;
  const out: Piece[] = [];
  for (let i = 0; i < edits.length; i++) {
    const e = edits[i] as Record<string, unknown> | null;
    const s = e && typeof e === "object" ? str(e["new_string"]) : null;
    if (s === null) return null;
    out.push({ label: `edit ${i + 1}`, text: s });
  }
  return out;
}

/** A path with the same file type and nothing that marks it as a test, an example or documentation. */
function placeless(path: string): string {
  const base = (path.split(/[\\/]/).pop() ?? "").replace(/\.(?:example|sample|template|tmpl|dist|test|spec)(?=\.|$)/gi, "");
  if (/^\.env/i.test(base)) return ".env";
  const ext = /\.\w{1,12}$/.exec(base)?.[0] ?? "";
  return /^\.(?:md|mdx|rst|adoc)$/i.test(ext) ? "text.txt" : `file${ext}`;
}

function deny(reason: string, findings: HookFindingRef[] = []): HookDecision {
  return { decision: "deny", reason, findings };
}

/** Decides on one PreToolUse event. `stdinJson` is the raw text Claude Code writes to the hook's stdin. */
export function hookCheck(stdinJson: string): HookDecision {
  let parsed: unknown;
  try {
    parsed = JSON.parse(stdinJson);
  } catch {
    const m = /"tool_name"\s*:\s*"([^"\\]{1,64})"/.exec(stdinJson);
    if (m && !WRITE_TOOLS.has(m[1]!)) return { decision: "allow", reason: "not a file-writing tool", findings: [] };
    return deny("BlackFortress could not parse the hook input, so it cannot check this write for secrets. Blocking to fail closed.");
  }
  const o = parsed && typeof parsed === "object" && !Array.isArray(parsed) ? (parsed as Record<string, unknown>) : null;
  const tool = o ? str(o["tool_name"]) : null;
  if (tool !== null && !WRITE_TOOLS.has(tool)) return { decision: "allow", reason: "not a file-writing tool", findings: [] };
  if (!o || tool === null) return deny("BlackFortress received hook input without a tool_name. Blocking to fail closed.");
  const input = o["tool_input"];
  if (!input || typeof input !== "object" || Array.isArray(input)) return deny(`BlackFortress could not read tool_input for ${tool}. Blocking to fail closed.`);
  const ti = input as Record<string, unknown>;
  const filePath = str(ti["file_path"]) ?? str(ti["notebook_path"]) ?? "";
  if (filePath === "") return deny(`BlackFortress could not read file_path for ${tool}. Blocking to fail closed.`);
  const pieces = piecesFor(tool, ti);
  if (pieces === null) return deny(`BlackFortress could not read the new text for ${tool}. Blocking to fail closed.`);
  if (pieces.reduce((n, p) => n + p.text.length, 0) > MAX_SCAN_CHARS) {
    return { decision: "ask", reason: `BlackFortress did not scan this ${tool}: the new text is larger than ${MAX_SCAN_CHARS} characters. Check it for secrets before allowing.`, findings: [] };
  }

  const blocking: { f: Finding; label: string }[] = [];
  const asking: { f: Finding; label: string }[] = [];
  const ratedByPlace = (isTestPath(filePath) || isExamplePath(filePath)) && !isLockfile(filePath) && !isMinifiedName(filePath);
  for (const piece of pieces) {
    const found = scanSecrets(filePath, piece.text);
    const known = new Set(found.filter((f) => severityAtLeast(f.severity, "medium") || f.suppressed).map((f) => `${f.ruleId}:${f.location?.startLine}`));
    // The scan rates a value low when only its place (tests, examples, docs)
    // speaks against it. It is about to be written, so a person can still say.
    for (const f of ratedByPlace ? scanSecrets(placeless(filePath), piece.text) : []) {
      if (!f.suppressed && f.confidence >= 0.5 && severityAtLeast(f.severity, "medium") && !known.has(`${f.ruleId}:${f.location?.startLine}`)) asking.push({ f, label: piece.label });
    }
    for (const f of found) {
      const serious = severityAtLeast(f.severity, "high");
      if (serious && !f.suppressed && f.confidence >= 0.5) blocking.push({ f, label: piece.label });
      else if (severityAtLeast(f.severity, "medium") || serious) asking.push({ f, label: piece.label });
    }
  }
  const refs = (list: { f: Finding }[]): HookFindingRef[] => list.map(({ f }) => ({ ruleId: f.ruleId, severity: f.severity, line: f.location?.startLine ?? 0 }));
  const describe = (list: { f: Finding; label: string }[]): string =>
    list
      .slice(0, 5)
      .map(({ f, label }) => `${f.ruleId} (${f.severity}) at line ${f.location?.startLine ?? "?"} of ${label}`)
      .join("; ") + (list.length > 5 ? `; and ${list.length - 5} more` : "");
  const where = safePath(filePath);
  if (blocking.length > 0) {
    return deny(
      `BlackFortress blocked this ${tool} to ${where}: it would write a secret: ${describe(blocking)}. Do not put credentials in files. Read the value from an environment variable or a secret manager, and reference it by name. If this is a real credential that was already shared, a person must rotate it.`,
      refs([...blocking, ...asking]),
    );
  }
  if (asking.length > 0) {
    return {
      decision: "ask",
      reason: `BlackFortress found something that may be a secret in this ${tool} to ${where}: ${describe(asking)}. Confirm it is not a real credential before allowing.`,
      findings: refs(asking),
    };
  }
  return { decision: "allow", reason: "no secrets found", findings: [] };
}

/**
 * The JSON Claude Code expects on stdout from a PreToolUse hook (exit code 0).
 * "allow" becomes an empty object rather than permissionDecision "allow", so
 * the person's normal permission prompts still apply.
 */
export function toClaudeHookOutput(d: HookDecision): { hookSpecificOutput?: { hookEventName: "PreToolUse"; permissionDecision: "deny" | "ask"; permissionDecisionReason?: string } } {
  if (d.decision === "allow") return {};
  const out: { hookEventName: "PreToolUse"; permissionDecision: "deny" | "ask"; permissionDecisionReason?: string } = { hookEventName: "PreToolUse", permissionDecision: d.decision };
  if (d.reason) out.permissionDecisionReason = d.reason;
  return { hookSpecificOutput: out };
}
