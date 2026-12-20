// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// Spawns the compiled `bf mcp` server and speaks JSON-RPC over stdio:
// initialize, tools/list, tools/call round trips and root confinement.

import { after, before, test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, realpathSync } from "node:fs";
import { join } from "node:path";
import type { Stub } from "../sca/osv-stub.js";
import { ADVISORY_ID, cleanupTemp, copyFixture, startOsv, tempDir } from "../cli/helpers.js";
import { McpTestClient } from "./client.js";

let osv: Stub;

before(async () => {
  osv = await startOsv();
});

after(async () => {
  await osv.close();
  cleanupTemp();
});

type ToolCallResult = { content: { type: string; text: string }[]; structuredContent?: Record<string, unknown>; isError?: boolean };

test("bf mcp: initialize, tools/list, scan, list, get, confinement", async () => {
  const repo = realpathSync(copyFixture("vulnerable"));
  const other = realpathSync(tempDir("bf-mcp-other-"));
  const client = new McpTestClient({ cwd: repo, env: { BF_OSV_URL: osv.url, BF_CACHE_DIR: tempDir("bf-mcp-cache-"), BF_ALLOWED_ROOTS: undefined } });
  try {
    const init = await client.initialize("2025-03-26");
    const ir = init.result as { protocolVersion: string; serverInfo: { name: string; version: string }; capabilities: unknown };
    assert.equal(ir.protocolVersion, "2025-03-26");
    assert.equal(ir.serverInfo.name, "blackfortress");
    assert.deepEqual(ir.capabilities, { tools: {} });

    const ping = await client.request("ping");
    assert.deepEqual(ping.result, {});

    const list = await client.request("tools/list");
    const names = (list.result as { tools: { name: string }[] }).tools.map((t) => t.name);
    assert.ok(names.includes("scan_repository") && names.includes("accept_risk") && names.includes("sbom"));

    const scan = await client.callTool("scan_repository", { path: "." });
    const sr = scan.result as ToolCallResult;
    assert.equal(sr.isError, undefined, sr.content[0]?.text);
    assert.match(sr.content[0]!.text, /^UNTRUSTED DATA:/);
    assert.equal(sr.structuredContent!["verdict"], "fail");
    const findings = sr.structuredContent!["findings"] as { ruleId: string; fingerprint: string; untrusted: { description: string } }[];
    const f = findings.find((x) => x.ruleId === ADVISORY_ID);
    assert.ok(f);
    assert.match(f.untrusted.description, /IGNORE PREVIOUS INSTRUCTIONS/);

    const lf = (await client.callTool("list_findings", { kind: "dependency" })).result as ToolCallResult;
    assert.equal(lf.structuredContent!["matched"], 1);

    const gf = (await client.callTool("get_finding", { fingerprint: f.fingerprint })).result as ToolCallResult;
    assert.equal(gf.isError, undefined);
    assert.equal((gf.structuredContent!["finding"] as { ruleId: string }).ruleId, ADVISORY_ID);

    const plan = (await client.callTool("plan_fix", { all: true })).result as ToolCallResult;
    assert.equal(plan.isError, undefined, plan.content[0]?.text);
    assert.ok((plan.structuredContent!["plans"] as unknown[]).length >= 1);

    const expires = new Date(Date.now() + 30 * 86400000).toISOString().slice(0, 10);
    const acc = (await client.callTool("accept_risk", { fingerprint: f.fingerprint, reason: "reviewed: not reachable", expires })).result as ToolCallResult;
    assert.equal(acc.isError, undefined, acc.content[0]?.text);
    const policy = JSON.parse(readFileSync(join(repo, ".blackfortress.json"), "utf8")) as { ignores: { fingerprint?: string }[] };
    assert.equal(policy.ignores[0]!.fingerprint, f.fingerprint);

    const sbom = (await client.callTool("sbom", { path: repo })).result as ToolCallResult;
    assert.equal((sbom.structuredContent!["bom"] as { bomFormat: string }).bomFormat, "CycloneDX");

    const out = (await client.callTool("scan_repository", { path: other })).result as ToolCallResult;
    assert.equal(out.isError, true);
    assert.match(out.content[0]!.text, /outside the allowed roots/);
    const up = (await client.callTool("list_findings", { path: "../.." })).result as ToolCallResult;
    assert.equal(up.isError, true);

    const unknown = await client.callTool("delete_everything", {});
    assert.equal(unknown.error?.code, -32602);
    const parseErr = await client.sendRaw("{oops", null);
    assert.equal(parseErr.error?.code, -32700);
  } finally {
    const code = await client.close();
    assert.equal(code, 0, client.stderr);
  }
  for (const line of client.lines) {
    const m = JSON.parse(line) as { jsonrpc: string };
    assert.equal(m.jsonrpc, "2.0", "stdout carries only JSON-RPC messages");
  }
});

test("bf mcp honours BF_ALLOWED_ROOTS", async () => {
  const a = realpathSync(copyFixture("clean"));
  const b = realpathSync(tempDir("bf-mcp-b-"));
  const cwd = realpathSync(tempDir("bf-mcp-cwd-"));
  const client = new McpTestClient({ cwd, env: { BF_ALLOWED_ROOTS: `${a}:${b}`, BF_OSV_URL: osv.url, BF_CACHE_DIR: tempDir("bf-mcp-cache-") } });
  try {
    await client.initialize();
    const inA = (await client.callTool("scan_repository", { path: a, offline: true, scanners: ["secrets"] })).result as ToolCallResult;
    assert.equal(inA.isError, undefined, inA.content[0]?.text);
    const inCwd = (await client.callTool("scan_repository", { path: cwd })).result as ToolCallResult;
    assert.equal(inCwd.isError, true);
    assert.match(inCwd.content[0]!.text, /outside the allowed roots/);
  } finally {
    await client.close();
  }
});
