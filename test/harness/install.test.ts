// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { installAgent, mergeClaudeHook, resolveServerCommand, hookCommandFor, AGENTS_START, AGENTS_END, HOOK_MATCHER } from "../../src/harness/install.js";
import { VERSION } from "../../src/version.js";
import { spawnSync } from "node:child_process";
import { cleanup, tempRepo } from "./helpers.js";

// dist-test/test/harness -> repository root
const PACKAGE_ROOT = resolve(import.meta.dirname, "..", "..", "..");

const EXISTING_SETTINGS = {
  permissions: { allow: ["Bash(npm test)"] },
  hooks: {
    PreToolUse: [{ matcher: "Bash", hooks: [{ type: "command", command: "./scripts/check-bash.sh" }] }],
    PostToolUse: [{ matcher: "Write", hooks: [{ type: "command", command: "prettier --write" }] }],
  },
};

test("installAgent writes every target once and is idempotent", () => {
  const root = tempRepo({
    ".mcp.json": JSON.stringify({ mcpServers: { other: { command: "other-server", args: [] } } }),
    ".claude/settings.json": JSON.stringify(EXISTING_SETTINGS),
    "AGENTS.md": "# Project rules\n\nUse tabs.\n",
  });
  try {
    const opts = { root, agents: ["claude", "codex", "cursor"] as const, hooks: true, mode: "npx" as const, packageRoot: PACKAGE_ROOT };
    const first = installAgent({ ...opts, agents: [...opts.agents] });
    assert.deepEqual(first.changed, [".claude/settings.json", ".claude/skills/blackfortress/SKILL.md", ".cursor/mcp.json", ".mcp.json", "AGENTS.md"]);
    assert.deepEqual(first.mcpServer, { command: "npx", args: ["-y", "blackfortress@" + VERSION, "mcp"] });

    const mcp = JSON.parse(readFileSync(join(root, ".mcp.json"), "utf8"));
    assert.deepEqual(mcp.mcpServers.other, { command: "other-server", args: [] });
    assert.deepEqual(mcp.mcpServers.blackfortress, { command: "npx", args: ["-y", "blackfortress@" + VERSION, "mcp"] });
    const cursor = JSON.parse(readFileSync(join(root, ".cursor", "mcp.json"), "utf8"));
    assert.deepEqual(cursor.mcpServers.blackfortress.args, ["-y", "blackfortress@" + VERSION, "mcp"]);

    const settings = JSON.parse(readFileSync(join(root, ".claude", "settings.json"), "utf8"));
    assert.deepEqual(settings.permissions, EXISTING_SETTINGS.permissions);
    assert.deepEqual(settings.hooks.PostToolUse, EXISTING_SETTINGS.hooks.PostToolUse);
    assert.equal(settings.hooks.PreToolUse.length, 2);
    assert.deepEqual(settings.hooks.PreToolUse[0], EXISTING_SETTINGS.hooks.PreToolUse[0]);
    assert.deepEqual(settings.hooks.PreToolUse[1], { matcher: "Write|Edit|MultiEdit|NotebookEdit", hooks: [{ type: "command", command: `npx -y blackfortress@${VERSION} hook || exit 2` }] });

    const skill = readFileSync(join(root, ".claude", "skills", "blackfortress", "SKILL.md"), "utf8");
    assert.equal(skill, readFileSync(join(PACKAGE_ROOT, "skills", "blackfortress", "SKILL.md"), "utf8"));

    const agents = readFileSync(join(root, "AGENTS.md"), "utf8");
    assert.ok(agents.startsWith("# Project rules\n\nUse tabs.\n"));
    assert.equal(agents.split(AGENTS_START).length, 2);
    assert.equal(agents.split(AGENTS_END).length, 2);
    assert.ok(!agents.includes("\nname: blackfortress"), "frontmatter is stripped");

    const second = installAgent({ ...opts, agents: [...opts.agents] });
    assert.deepEqual(second.changed, []);
    assert.equal(readFileSync(join(root, "AGENTS.md"), "utf8"), agents);
  } finally {
    cleanup(root);
  }
});

test("installAgent replaces its own AGENTS.md section in place and refuses invalid JSON", () => {
  const root = tempRepo({ "AGENTS.md": `intro\n\n${AGENTS_START}\nold text\n${AGENTS_END}\n\noutro\n`, ".cursor/mcp.json": "{ not json" });
  try {
    const r = installAgent({ root, agents: ["generic"], mode: "npx", packageRoot: PACKAGE_ROOT });
    assert.deepEqual(r.changed, ["AGENTS.md"]);
    const text = readFileSync(join(root, "AGENTS.md"), "utf8");
    assert.ok(text.startsWith("intro\n\n" + AGENTS_START));
    assert.ok(text.endsWith(AGENTS_END + "\n\noutro\n"));
    assert.ok(!text.includes("old text"));
    assert.throws(() => installAgent({ root, agents: ["cursor"], mode: "npx", packageRoot: PACKAGE_ROOT }), /not valid JSON/);
    assert.equal(readFileSync(join(root, ".cursor", "mcp.json"), "utf8"), "{ not json");
  } finally {
    cleanup(root);
  }
});

test("local mode points at this checkout's dist/cli.js, and an existing bf hook is not duplicated", () => {
  const root = tempRepo({
    ".claude/settings.json": JSON.stringify({ hooks: { PreToolUse: [{ matcher: "Write", hooks: [{ type: "command", command: "bf hook" }] }] } }),
  });
  try {
    const r = installAgent({ root, agents: ["claude"], hooks: true, mode: "local", packageRoot: PACKAGE_ROOT });
    assert.equal(r.mcpServer.command, "node");
    assert.deepEqual(r.mcpServer.args, [join(PACKAGE_ROOT, "dist", "cli.js"), "mcp"]);
    const settings = JSON.parse(readFileSync(join(root, ".claude", "settings.json"), "utf8"));
    assert.equal(settings.hooks.PreToolUse.length, 1);
    // The hand-written command is kept; only the matcher widens to cover NotebookEdit.
    assert.deepEqual(settings.hooks.PreToolUse[0], { matcher: HOOK_MATCHER, hooks: [{ type: "command", command: "bf hook" }] });
  } finally {
    cleanup(root);
  }
});

test("auto mode runs this installed copy by absolute path, even from node_modules; npx pins the version", () => {
  const nm = join("/opt", "proj", "node_modules", "blackfortress");
  assert.deepEqual(resolveServerCommand("auto", nm), { command: "node", args: [join(nm, "dist", "cli.js"), "mcp"], local: true });
  assert.deepEqual(resolveServerCommand("npx", nm).args, ["-y", `blackfortress@${VERSION}`, "mcp"]);
});

test("the hook command fails closed: a hook that cannot start exits 2", () => {
  const cmd = hookCommandFor(true, "/nonexistent/blackfortress");
  assert.ok(cmd.endsWith("|| exit 2"));
  const r = spawnSync("sh", ["-c", cmd], { input: "{}", encoding: "utf8" });
  assert.equal(r.status, 2);
});

test("an older BlackFortress hook entry is upgraded to the current matcher and command", () => {
  const old = { hooks: { PreToolUse: [{ matcher: "Write|Edit|MultiEdit", hooks: [{ type: "command", command: "npx -y blackfortress hook" }] }] } };
  const cmd = hookCommandFor(false, "/x");
  const merged = mergeClaudeHook(old, cmd) as { hooks: { PreToolUse: { matcher: string; hooks: { command: string }[] }[] } };
  assert.equal(merged.hooks.PreToolUse.length, 1);
  assert.equal(merged.hooks.PreToolUse[0]!.matcher, HOOK_MATCHER);
  assert.ok(HOOK_MATCHER.includes("NotebookEdit"));
  assert.equal(merged.hooks.PreToolUse[0]!.hooks[0]!.command, cmd);
  assert.deepEqual(mergeClaudeHook(merged, cmd), merged);
});
