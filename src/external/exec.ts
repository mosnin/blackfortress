// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// Runs an external tool with execFile (never a shell), a timeout and a
// bounded output buffer. Never throws: failures come back as a result.

import { execFile, execFileSync } from "node:child_process";

export const TOOL_TIMEOUT_MS = 300_000;
export const TOOL_MAX_BUFFER = 64 * 1024 * 1024;

export interface ToolRun {
  /** Process exit code, or null when the process was killed or could not start. */
  code: number | null;
  stdout: string;
  stderr: string;
  /** Set when the process could not start, timed out or overflowed its buffer. */
  error?: string;
  durationMs: number;
}

export interface ToolRunOptions {
  cwd: string;
  timeoutMs?: number;
  maxBuffer?: number;
  env?: NodeJS.ProcessEnv;
}

export function runTool(file: string, args: string[], opts: ToolRunOptions): Promise<ToolRun> {
  const started = Date.now();
  return new Promise((resolve) => {
    execFile(
      file,
      args,
      {
        cwd: opts.cwd,
        timeout: opts.timeoutMs ?? TOOL_TIMEOUT_MS,
        maxBuffer: opts.maxBuffer ?? TOOL_MAX_BUFFER,
        env: opts.env ?? process.env,
        windowsHide: true,
        encoding: "utf8",
        shell: false,
      },
      (err, stdout, stderr) => {
        const durationMs = Date.now() - started;
        if (!err) return resolve({ code: 0, stdout, stderr, durationMs });
        const e = err as NodeJS.ErrnoException & { code?: number | string; killed?: boolean; signal?: string };
        if (typeof e.code === "number") return resolve({ code: e.code, stdout, stderr, durationMs });
        let reason = "failed to run";
        if (e.killed || e.signal) reason = `terminated (${e.signal ?? "killed"}), possibly the ${Math.round((opts.timeoutMs ?? TOOL_TIMEOUT_MS) / 1000)} s timeout`;
        if (e.code === "ENOENT") reason = "executable not found";
        if (e.code === "ERR_CHILD_PROCESS_STDIO_MAXBUFFER") reason = "output exceeded the buffer limit";
        resolve({ code: null, stdout: stdout ?? "", stderr: stderr ?? "", error: reason, durationMs });
      },
    );
  });
}

/** Synchronous short call used only for version probes. Returns combined output or "" on failure. */
export function probeTool(file: string, args: string[], timeoutMs = 10_000): string {
  try {
    return execFileSync(file, args, { timeout: timeoutMs, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], windowsHide: true, maxBuffer: 1024 * 1024 });
  } catch (err) {
    const e = err as { stdout?: string; stderr?: string };
    return `${e.stdout ?? ""}${e.stderr ?? ""}`;
  }
}

/** Last part of stderr, one line, for coverage details. */
export function stderrTail(stderr: string, max = 300): string {
  const t = stderr.replace(/\s+/g, " ").trim();
  return t.length > max ? "..." + t.slice(t.length - max) : t;
}

/** Extracts the first dotted version number from tool output. */
export function parseVersion(text: string): string | undefined {
  const m = /v?(\d+\.\d+(?:\.\d+)?)/.exec(text);
  return m?.[1];
}
