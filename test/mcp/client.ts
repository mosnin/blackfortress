// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// A minimal MCP stdio client for tests: spawns `bf mcp`, writes JSON-RPC
// lines, and matches responses to requests by id.

import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import { CLI_PATH } from "../cli/helpers.js";

export interface RpcMessage {
  jsonrpc: string;
  id?: string | number | null;
  result?: Record<string, unknown>;
  error?: { code: number; message: string };
}

export class McpTestClient {
  readonly child: ChildProcessWithoutNullStreams;
  /** Every stdout line, raw. Each must be a JSON-RPC message. */
  readonly lines: string[] = [];
  stderr = "";
  private buffer = "";
  private nextId = 1;
  private readonly waiting = new Map<string | number | null, (m: RpcMessage) => void>();
  private readonly unmatched: RpcMessage[] = [];

  constructor(opts: { cwd: string; env?: Record<string, string | undefined> }) {
    const env: NodeJS.ProcessEnv = { ...process.env, BF_DEBUG: undefined, ...opts.env };
    for (const k of Object.keys(env)) if (env[k] === undefined) delete env[k];
    this.child = spawn(process.execPath, [CLI_PATH, "mcp"], { cwd: opts.cwd, env, stdio: ["pipe", "pipe", "pipe"] });
    this.child.stdout.setEncoding("utf8").on("data", (c: string) => this.onData(c));
    this.child.stderr.setEncoding("utf8").on("data", (c: string) => (this.stderr += c));
  }

  private onData(chunk: string): void {
    this.buffer += chunk;
    let nl: number;
    while ((nl = this.buffer.indexOf("\n")) >= 0) {
      const line = this.buffer.slice(0, nl);
      this.buffer = this.buffer.slice(nl + 1);
      this.lines.push(line);
      const msg = JSON.parse(line) as RpcMessage;
      const id = msg.id ?? null;
      const w = this.waiting.get(id);
      if (w) {
        this.waiting.delete(id);
        w(msg);
      } else this.unmatched.push(msg);
    }
  }

  /** Sends a raw line and resolves with the response whose id is `expectId`. */
  sendRaw(line: string, expectId: string | number | null): Promise<RpcMessage> {
    const idx = this.unmatched.findIndex((m) => (m.id ?? null) === expectId);
    const p =
      idx >= 0
        ? Promise.resolve(this.unmatched.splice(idx, 1)[0]!)
        : new Promise<RpcMessage>((res, rej) => {
            const t = setTimeout(() => rej(new Error(`timeout waiting for id ${String(expectId)}; stderr: ${this.stderr}`)), 20000);
            this.waiting.set(expectId, (m) => {
              clearTimeout(t);
              res(m);
            });
          });
    this.child.stdin.write(line + "\n");
    return p;
  }

  request(method: string, params?: Record<string, unknown>): Promise<RpcMessage> {
    const id = this.nextId++;
    const msg: Record<string, unknown> = { jsonrpc: "2.0", id, method };
    if (params !== undefined) msg["params"] = params;
    return this.sendRaw(JSON.stringify(msg), id);
  }

  notify(method: string, params?: Record<string, unknown>): void {
    const msg: Record<string, unknown> = { jsonrpc: "2.0", method };
    if (params !== undefined) msg["params"] = params;
    this.child.stdin.write(JSON.stringify(msg) + "\n");
  }

  async initialize(version = "2025-06-18"): Promise<RpcMessage> {
    const r = await this.request("initialize", { protocolVersion: version, capabilities: {}, clientInfo: { name: "bf-test", version: "0" } });
    this.notify("notifications/initialized");
    return r;
  }

  callTool(name: string, args: Record<string, unknown>): Promise<RpcMessage> {
    return this.request("tools/call", { name, arguments: args });
  }

  /** Closes stdin and waits for the process to exit. */
  close(): Promise<number | null> {
    return new Promise((res) => {
      if (this.child.exitCode !== null) return res(this.child.exitCode);
      this.child.on("close", (code) => res(code));
      this.child.stdin.end();
    });
  }
}
