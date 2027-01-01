// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// Installs BlackFortress into a repository for coding agents: the MCP server
// entry, the skill file, an AGENTS.md section and, on request, a Claude Code
// PreToolUse hook. Every write is a merge: existing servers, hooks and text
// are kept, and running it twice changes nothing the second time.

import { existsSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import type { AgentKind, InstallAgentOptions, InstallAgentResult } from "./types.js";
import { HarnessInputError } from "./errors.js";
import { VERSION } from "../version.js";
import { errorMessage, writeFileAtomic } from "./util.js";

export const MCP_SERVER_NAME = "blackfortress";
export const AGENTS_START = "<!-- blackfortress:start -->";
export const AGENTS_END = "<!-- blackfortress:end -->";
export const HOOK_MATCHER = "Write|Edit|MultiEdit|NotebookEdit";
/** The npm spec used in npx mode: always an exact version, never a floating name. */
export const NPX_PACKAGE = `blackfortress@${VERSION}`;
const KNOWN_AGENTS: ReadonlySet<string> = new Set(["claude", "codex", "cursor", "generic"]);
const OUR_HOOK_RE = /(^|[\s/"'])(bf|blackfortress(?:@[\w.-]+)?|cli\.js)["']?\s+hook(\s|$)/;

type Json = Record<string, unknown>;

/** The package root (holds skills/ and dist/) derived from this module's location: dist/harness/install.js. */
/**
 * The installed package's root: the nearest ancestor of this module that has a
 * package.json. Works for dist/harness (published layout) and for the test
 * build in dist-test/src/harness alike.
 */
export function defaultPackageRoot(): string {
  const here = dirname(fileURLToPath(import.meta.url));
  let dir = here;
  for (let i = 0; i < 6; i++) {
    if (existsSync(join(dir, "package.json"))) return dir;
    const up = dirname(dir);
    if (up === dir) break;
    dir = up;
  }
  return resolve(here, "..", "..");
}

/**
 * The MCP server command. "auto" and "local" run this installed copy by its
 * absolute path (from a checkout or from node_modules alike), so nothing is
 * fetched from the registry at hook or server start. "npx" pins the exact
 * version of this release; it never runs a floating package name.
 */
export function resolveServerCommand(mode: InstallAgentOptions["mode"], packageRoot: string): { command: string; args: string[]; local: boolean } {
  if (mode !== "npx") return { command: "node", args: [join(packageRoot, "dist", "cli.js"), "mcp"], local: true };
  return { command: "npx", args: ["-y", NPX_PACKAGE, "mcp"], local: false };
}

/**
 * The PreToolUse hook command. Claude Code treats any exit code other than 0
 * and 2 as a non-blocking error and lets the write through, so a hook that
 * cannot start (missing node, missing package, registry error) would fail
 * open. `|| exit 2` turns every such failure into a block.
 */
export function hookCommandFor(local: boolean, packageRoot: string): string {
  const base = local ? `node ${shellQuote(join(packageRoot, "dist", "cli.js"))} hook` : `npx -y ${NPX_PACKAGE} hook`;
  return `${base} || exit 2`;
}

function shellQuote(s: string): string {
  return /^[A-Za-z0-9_./:@=-]+$/.test(s) ? s : `'${s.replace(/'/g, `'\\''`)}'`;
}

function readJsonObject(path: string): Json {
  if (!existsSync(path)) return {};
  const text = readFileSync(path, "utf8");
  if (text.trim() === "") return {};
  let v: unknown;
  try {
    v = JSON.parse(text);
  } catch (e) {
    throw new HarnessInputError(`${path} is not valid JSON (${errorMessage(e)}); fix it by hand, BlackFortress will not overwrite it`);
  }
  if (!v || typeof v !== "object" || Array.isArray(v)) throw new HarnessInputError(`${path} must hold a JSON object`);
  return v as Json;
}

function writeJsonIfChanged(root: string, path: string, before: Json, after: Json, changed: Set<string>, rel: string): void {
  if (existsSync(path) && JSON.stringify(before) === JSON.stringify(after)) return;
  writeFileAtomic(path, JSON.stringify(after, null, 2) + "\n", root);
  changed.add(rel);
}

/** Merges the blackfortress server into an MCP config file ({ mcpServers: { ... } }). */
export function mergeMcpConfig(existing: Json, server: { command: string; args: string[] }): Json {
  const out: Json = structuredClone(existing);
  const servers = out["mcpServers"];
  if (servers !== undefined && (!servers || typeof servers !== "object" || Array.isArray(servers))) throw new HarnessInputError("mcpServers must be an object");
  const merged: Json = { ...((servers as Json | undefined) ?? {}) };
  const prev = merged[MCP_SERVER_NAME];
  const prevObj = prev && typeof prev === "object" && !Array.isArray(prev) ? (prev as Json) : {};
  merged[MCP_SERVER_NAME] = { ...prevObj, command: server.command, args: [...server.args] };
  out["mcpServers"] = merged;
  return out;
}

/** Commands an earlier install-agent wrote (rewritten on upgrade); a hand-written command such as "bf hook" is kept. */
const GENERATED_HOOK_RE = /^(?:npx -y blackfortress(?:@[\w.-]+)? hook|node \S*cli\.js'? hook)(?: \|\| exit 2)?$/;
function isGenerated(c: unknown): boolean {
  return typeof c === "string" && GENERATED_HOOK_RE.test(c);
}

/** Adds the PreToolUse hook unless one that runs `bf hook` is already there. Other hooks are kept as they are. */
export function mergeClaudeHook(existing: Json, hookCommand: string): Json {
  const out: Json = structuredClone(existing);
  const hooks = out["hooks"];
  if (hooks !== undefined && (!hooks || typeof hooks !== "object" || Array.isArray(hooks))) throw new HarnessInputError("hooks in .claude/settings.json must be an object");
  const h: Json = { ...((hooks as Json | undefined) ?? {}) };
  const pre = h["PreToolUse"];
  if (pre !== undefined && !Array.isArray(pre)) throw new HarnessInputError("hooks.PreToolUse in .claude/settings.json must be an array");
  const isOurs = (x: unknown): boolean => {
    const c = (x as Json | null)?.["command"];
    return typeof c === "string" && (c === hookCommand || OUR_HOOK_RE.test(c));
  };
  let present = false;
  // An entry installed by an older release is upgraded in place: the current
  // matcher (NotebookEdit included) and the fail-closed command.
  const list: unknown[] = ((pre as unknown[] | undefined) ?? []).map((entry) => {
    const e = entry as Json | null;
    const inner = e?.["hooks"];
    if (!e || !Array.isArray(inner) || !inner.some(isOurs)) return entry;
    present = true;
    return { ...e, matcher: HOOK_MATCHER, hooks: inner.map((x) => (isOurs(x) && isGenerated((x as Json)["command"]) ? { ...(x as Json), command: hookCommand } : x)) };
  });
  if (!present) list.push({ matcher: HOOK_MATCHER, hooks: [{ type: "command", command: hookCommand }] });
  h["PreToolUse"] = list;
  out["hooks"] = h;
  return out;
}

/** Replaces the text between the markers, or appends a marked section. */
export function upsertMarkedSection(existing: string, body: string): string {
  const block = `${AGENTS_START}\n${body.trim()}\n${AGENTS_END}`;
  const start = existing.indexOf(AGENTS_START);
  const end = existing.indexOf(AGENTS_END);
  if (start >= 0 && end > start) return existing.slice(0, start) + block + existing.slice(end + AGENTS_END.length);
  if (existing.trim() === "") return block + "\n";
  return existing.replace(/\s*$/, "") + "\n\n" + block + "\n";
}

function stripFrontmatter(md: string): string {
  const m = /^---\r?\n[\s\S]*?\r?\n---\r?\n/.exec(md);
  return m ? md.slice(m[0].length) : md;
}

export function installAgent(opts: InstallAgentOptions): InstallAgentResult {
  const root = resolve(opts.root);
  if (!existsSync(root)) throw new HarnessInputError(`${root} does not exist`);
  for (const a of opts.agents) if (!KNOWN_AGENTS.has(a)) throw new HarnessInputError(`unknown agent "${a}" (use claude, codex, cursor or generic)`);
  const packageRoot = opts.packageRoot ?? defaultPackageRoot();
  const server = resolveServerCommand(opts.mode ?? "auto", packageRoot);
  const mcpServer = { command: server.command, args: server.args };
  const hookCommand = hookCommandFor(server.local, packageRoot);
  const changed = new Set<string>();
  const agents = new Set<AgentKind>(opts.agents);

  const skillSource = join(packageRoot, "skills", "blackfortress", "SKILL.md");
  const needSkill = agents.has("claude") || agents.has("codex") || agents.has("generic");
  if (needSkill && !existsSync(skillSource)) throw new HarnessInputError(`skill file not found at ${skillSource}`);
  const skill = needSkill ? readFileSync(skillSource, "utf8") : "";

  if (agents.has("claude")) {
    const p = join(root, ".mcp.json");
    const before = readJsonObject(p);
    writeJsonIfChanged(root, p, before, mergeMcpConfig(before, mcpServer), changed, ".mcp.json");
    const dest = join(root, ".claude", "skills", "blackfortress", "SKILL.md");
    if (!existsSync(dest) || readFileSync(dest, "utf8") !== skill) {
      writeFileAtomic(dest, skill, root);
      changed.add(".claude/skills/blackfortress/SKILL.md");
    }
  }
  if (agents.has("cursor")) {
    const p = join(root, ".cursor", "mcp.json");
    const before = readJsonObject(p);
    writeJsonIfChanged(root, p, before, mergeMcpConfig(before, mcpServer), changed, ".cursor/mcp.json");
  }
  if (agents.has("codex") || agents.has("generic")) {
    const p = join(root, "AGENTS.md");
    const before = existsSync(p) ? readFileSync(p, "utf8") : "";
    const body = [
      "## BlackFortress security harness",
      "",
      `MCP server: \`${[mcpServer.command, ...mcpServer.args].map(shellQuote).join(" ")}\` (stdio). Without MCP, use the \`bf\` command.`,
      "",
      stripFrontmatter(skill).trim(),
    ].join("\n");
    const after = upsertMarkedSection(before, body);
    if (after !== before) {
      writeFileAtomic(p, after, root);
      changed.add("AGENTS.md");
    }
  }
  if (opts.hooks) {
    const p = join(root, ".claude", "settings.json");
    const before = readJsonObject(p);
    writeJsonIfChanged(root, p, before, mergeClaudeHook(before, hookCommand), changed, ".claude/settings.json");
  }
  const result: InstallAgentResult = { changed: [...changed].sort(), mcpServer };
  if (opts.hooks) result.hookCommand = hookCommand;
  return result;
}
