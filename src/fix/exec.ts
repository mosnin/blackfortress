// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// Runs git, npm, pnpm and gh for `bf fix`: no shell, an allowlisted
// environment, a timeout, a bounded output buffer, and a process group of its
// own so a timeout or an abort also kills grandchildren.

import { spawn } from "node:child_process";
import { delimiter, isAbsolute } from "node:path";
import { safeTail } from "../harness/commands.js";
import { isInside } from "../safefs.js";

export interface RunOptions {
  cwd: string;
  env: NodeJS.ProcessEnv;
  timeoutMs: number;
  input?: string;
  signal?: AbortSignal;
  maxBytes?: number;
}

export interface RunResult {
  /** Exit code, or null when the process was killed or could not start. */
  code: number | null;
  stdout: string;
  stderr: string;
  timedOut: boolean;
  /** Set when the process could not start or overflowed its buffer. */
  error?: string;
}

export class FixAbortedError extends Error {
  constructor() {
    super("interrupted");
    this.name = "FixAbortedError";
  }
}

const MAX_BYTES = 128 * 1024 * 1024;

export function run(file: string, args: readonly string[], opts: RunOptions): Promise<RunResult> {
  return new Promise((resolvePromise, rejectPromise) => {
    if (opts.signal?.aborted) {
      rejectPromise(new FixAbortedError());
      return;
    }
    const child = spawn(file, [...args], { cwd: opts.cwd, env: opts.env, shell: false, detached: process.platform !== "win32", windowsHide: true, stdio: ["pipe", "pipe", "pipe"] });
    const out: Buffer[] = [];
    const err: Buffer[] = [];
    let size = 0;
    let timedOut = false;
    let error: string | undefined;
    const kill = (): void => {
      try {
        if (child.pid !== undefined && process.platform !== "win32") process.kill(-child.pid, "SIGKILL");
        else child.kill("SIGKILL");
      } catch {
        child.kill("SIGKILL");
      }
    };
    const timer = setTimeout(() => {
      timedOut = true;
      kill();
    }, opts.timeoutMs);
    const onAbort = (): void => kill();
    opts.signal?.addEventListener("abort", onAbort, { once: true });
    const collect = (list: Buffer[]) => (c: Buffer) => {
      size += c.length;
      if (size > (opts.maxBytes ?? MAX_BYTES)) {
        error = "output exceeded the buffer limit";
        kill();
      } else list.push(c);
    };
    child.stdout.on("data", collect(out));
    child.stderr.on("data", collect(err));
    child.stdin.on("error", () => undefined);
    child.stdin.end(opts.input ?? "");
    let settled = false;
    const finish = (code: number | null): void => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      opts.signal?.removeEventListener("abort", onAbort);
      if (opts.signal?.aborted) {
        rejectPromise(new FixAbortedError());
        return;
      }
      const r: RunResult = { code: timedOut || error !== undefined ? null : code, stdout: Buffer.concat(out).toString("utf8"), stderr: Buffer.concat(err).toString("utf8"), timedOut };
      if (error !== undefined) r.error = error;
      resolvePromise(r);
    };
    child.on("error", (e: NodeJS.ErrnoException) => {
      error = e.code === "ENOENT" ? "executable not found" : e.message;
      finish(null);
    });
    child.on("close", (code) => finish(code));
  });
}

const BASE_ENV: readonly string[] = [
  "PATH", "HOME", "USER", "LOGNAME", "LANG", "LANGUAGE", "TZ", "TMPDIR", "TMP", "TEMP",
  "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_DATA_HOME", "XDG_RUNTIME_DIR",
  "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "no_proxy", "all_proxy",
  "NODE_EXTRA_CA_CERTS", "SSL_CERT_FILE", "SSL_CERT_DIR", "CURL_CA_BUNDLE",
  "SystemRoot", "SYSTEMROOT", "ComSpec", "APPDATA", "LOCALAPPDATA", "USERPROFILE", "PATHEXT",
];

/** Copies only the named variables (and LC_*). PATH loses entries that are relative or inside `untrusted`. */
export function pickEnv(env: NodeJS.ProcessEnv, extra: readonly string[], untrusted: readonly string[]): NodeJS.ProcessEnv {
  const allow = new Set([...BASE_ENV, ...extra]);
  const out: NodeJS.ProcessEnv = {};
  for (const [k, v] of Object.entries(env)) if (v !== undefined && (allow.has(k) || k.startsWith("LC_"))) out[k] = v;
  out["PATH"] = (env["PATH"] ?? "")
    .split(delimiter)
    .filter((d) => d !== "" && isAbsolute(d) && !untrusted.some((u) => isInside(u, d)))
    .join(delimiter);
  return out;
}

/** Variable names an operator adds through BF_FIX_ENV_PASS (comma separated). */
export function extraEnvNames(env: NodeJS.ProcessEnv): string[] {
  return (env["BF_FIX_ENV_PASS"] ?? "").split(",").map((x) => x.trim()).filter(Boolean);
}

/** Replaces token values from the environment and credentials in URLs. */
export function scrub(text: string, env: NodeJS.ProcessEnv): string {
  let out = text;
  for (const [k, v] of Object.entries(env)) {
    if (v && v.length >= 8 && /TOKEN|SECRET|PASSWORD|_KEY$|_AUTH/i.test(k)) out = out.split(v).join("[withheld]");
  }
  return out.replace(/([a-z][a-z0-9+.-]*:\/\/)[^\s/@]+@/gi, "$1[withheld]@");
}

/** The last useful lines of a failed command, on one line, with secrets withheld. */
export function failureText(r: RunResult, env: NodeJS.ProcessEnv, max = 400): string {
  if (r.timedOut) return "timed out";
  const raw = (r.stderr.trim() + "\n" + r.stdout.trim()).split(/\r?\n/).map((l) => l.trim());
  const errors = raw.filter((l) => /\b(ERR_|error|fatal|ERR!)/i.test(l) && !/complete log of this run/i.test(l));
  const pick = (errors.length > 0 ? errors : raw.filter(Boolean)).slice(0, 6).join("; ");
  // eslint-disable-next-line no-control-regex
  const text = safeTail(scrub(pick.replace(/\u001b\[[0-9;]*[A-Za-z]/g, ""), env)).replace(/\s+/g, " ").trim();
  const head = r.error ?? (r.code === null ? "killed" : `exit ${r.code}`);
  return `${head}${text ? ": " + (text.length > max ? text.slice(0, max - 3) + "..." : text) : ""}`;
}
