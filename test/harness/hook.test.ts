// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin

import { test } from "node:test";
import assert from "node:assert/strict";
import { hookCheck, toClaudeHookOutput } from "../../src/harness/hook.js";
import { ALNUM, Fake, fakeValues } from "../secrets/fake.js";

const V = fakeValues(4242);
const AWS = V["AWS_ACCESS_KEY"]!;
const GH = V["GITHUB_TOKEN"]!;
const JWT = V["JWT"]!;

function event(tool: string, input: unknown): string {
  return JSON.stringify({ session_id: "s", hook_event_name: "PreToolUse", tool_name: tool, tool_input: input });
}

function assertNoLeak(text: string, secret: string): void {
  assert.ok(!text.includes(secret), "secret value leaked");
  for (let i = 0; i + 8 <= secret.length; i++) assert.ok(!text.includes(secret.slice(i, i + 8)), `8-character piece of the secret leaked: offset ${i}`);
}

test("Write with a critical secret is denied, naming rule and line but never the value", () => {
  const content = `export const region = "us-east-1";\nexport const accessKeyId = "${AWS}";\n`;
  const d = hookCheck(event("Write", { file_path: "src/aws.ts", content }));
  assert.equal(d.decision, "deny");
  assert.ok(d.reason!.includes("BF-SECRET-AWS-ACCESS-KEY"));
  assert.ok(d.reason!.includes("line 2"));
  assert.ok(d.reason!.includes("src/aws.ts"));
  assert.deepEqual(d.findings?.[0], { ruleId: "BF-SECRET-AWS-ACCESS-KEY", severity: "critical", line: 2 });
  const out = JSON.stringify(toClaudeHookOutput(d));
  assertNoLeak(out, AWS);
  assertNoLeak(JSON.stringify(d), AWS);
  assert.equal(toClaudeHookOutput(d).hookSpecificOutput?.permissionDecision, "deny");
});

test("Edit and MultiEdit scan only the new text", () => {
  const edit = hookCheck(event("Edit", { file_path: "a.py", old_string: `token = "${GH}"`, new_string: 'token = os.environ["GH_TOKEN"]' }));
  assert.equal(edit.decision, "allow", edit.reason);
  const multi = hookCheck(event("MultiEdit", { file_path: "b.js", edits: [{ old_string: "a", new_string: "const x = 1;" }, { old_string: "b", new_string: `const t = "${GH}";` }] }));
  assert.equal(multi.decision, "deny");
  assert.ok(multi.reason!.includes("BF-SECRET-GITHUB-TOKEN"));
  assert.ok(multi.reason!.includes("edit 2"));
  assertNoLeak(JSON.stringify(multi), GH);
});

test("a medium-severity match asks instead of denying", () => {
  const d = hookCheck(event("Write", { file_path: "src/session.ts", content: `const sample = "${JWT}";\n` }));
  assert.equal(d.decision, "ask", d.reason);
  assert.ok(d.reason!.includes("BF-SECRET-JWT"));
  assertNoLeak(JSON.stringify(d), JWT);
});

test("a generic value that is rated low only for its place still asks", () => {
  const value = new Fake(77).chars(ALNUM, 32);
  for (const [file_path, content] of [["tests/a.py", `client_secret = "${value}"\n`], ["apps/docs/config.ts", `export default { apiToken: "${value}" };\n`], ["config/.env.example", `API_TOKEN=${value}\n`], ["/abs/repo/docs/setup.md", `    client_secret = "${value}"\n`]] as const) {
    const d = hookCheck(event("Write", { file_path, content }));
    assert.equal(d.decision, "ask", file_path);
    assert.deepEqual(d.findings, [{ ruleId: "BF-SECRET-GENERIC", severity: "medium", line: 1 }]);
    assertNoLeak(JSON.stringify(d), value);
  }
  // Low for another reason, or a placeholder: nothing to ask.
  for (const [file_path, content] of [["tests/a.py", 'JWT_SECRET = "my-super-secret-jwt-key-2024"\n'], ["docs/ci.yml", "URL: postgresql://acme:acme@localhost:5432/acme\n"], ["tests/package-lock.json", `{ "token": "${value}" }\n`]] as const) assert.equal(hookCheck(event("Write", { file_path, content })).decision, "allow", file_path);
});

test("clean writes and other tools are allowed", () => {
  assert.equal(hookCheck(event("Write", { file_path: "a.ts", content: "export const x = process.env.API_KEY;\n" })).decision, "allow");
  assert.equal(hookCheck(event("Bash", { command: `echo ${AWS}` })).decision, "allow");
  assert.equal(hookCheck(event("Read", { file_path: "a" })).decision, "allow");
  assert.deepEqual(toClaudeHookOutput(hookCheck(event("Read", { file_path: "a" }))), {}, "allow never bypasses the user's own permission prompts");
});

test("fails closed on malformed input for write tools only", () => {
  assert.equal(hookCheck("{ not json").decision, "deny");
  assert.equal(hookCheck('{"tool_name":"Write", "tool_input": {').decision, "deny");
  assert.equal(hookCheck('{"tool_name":"Bash", "tool_input": {').decision, "allow");
  assert.equal(hookCheck(event("Write", { file_path: "a.ts" })).decision, "deny");
  assert.equal(hookCheck(event("Write", "string input")).decision, "deny");
  assert.equal(hookCheck(event("Edit", { file_path: "a.ts", new_string: 5 })).decision, "deny");
  assert.equal(hookCheck(event("MultiEdit", { file_path: "a.ts", edits: [{ new_string: null }] })).decision, "deny");
  assert.equal(hookCheck(JSON.stringify({ tool_input: {} })).decision, "deny");
  assert.equal(hookCheck("[]").decision, "deny");
});

test("NotebookEdit cells are scanned like writes; deleting a cell is allowed", () => {
  const d = hookCheck(event("NotebookEdit", { notebook_path: "/r/a.ipynb", new_source: `t = "${GH}"` }));
  assert.equal(d.decision, "deny");
  assert.ok(d.reason!.includes("BF-SECRET-GITHUB-TOKEN"));
  assertNoLeak(JSON.stringify(d), GH);
  assert.equal(hookCheck(event("NotebookEdit", { notebook_path: "/r/a.ipynb", new_source: "print(1)" })).decision, "allow");
  assert.equal(hookCheck(event("NotebookEdit", { notebook_path: "/r/a.ipynb", cell_id: "c1", edit_mode: "delete" })).decision, "allow");
  assert.equal(hookCheck(event("NotebookEdit", { notebook_path: "/r/a.ipynb" })).decision, "deny");
});
