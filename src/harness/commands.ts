// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// Runs the verify commands from the policy file. Commands go through `sh -c`
// because they are written by the repository owner in .blackfortress.json,
// the same trust level as a package.json script. They are never taken from
// scan output, advisories, findings or tool arguments.

import { execFile } from "node:child_process";
import { sha256 } from "../hash.js";
import { redactSecretsInText, scanSecrets } from "../secrets/index.js";
import type { CommandRecord } from "./types.js";

export const DEFAULT_COMMAND_TIMEOUT_MS = 10 * 60 * 1000;
const MAX_BUFFER = 32 * 1024 * 1024;
const TAIL_LINES = 40;
const TAIL_CHARS = 4000;

/** Environment variables passed to verify commands: what build and test tools need, no credentials. */
export const COMMAND_ENV_ALLOW: ReadonlySet<string> = new Set([
  "PATH", "HOME", "USER", "LOGNAME", "SHELL", "LANG", "LANGUAGE", "TERM", "TMPDIR", "TMP", "TEMP", "TZ", "CI", "PWD",
  "JAVA_HOME", "GOPATH", "GOROOT", "GOCACHE", "GOMODCACHE", "GOFLAGS", "GOPROXY", "GONOSUMDB", "GOPRIVATE",
  "CARGO_HOME", "RUSTUP_HOME", "PYTHONPATH", "VIRTUAL_ENV", "NVM_DIR", "NODE_EXTRA_CA_CERTS", "SSL_CERT_FILE", "SSL_CERT_DIR",
  "REQUESTS_CA_BUNDLE", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy",
]);

/**
 * The environment for verify commands: the allowlist, LC_* locale variables,
 * and any names listed (comma separated) in BF_VERIFY_ENV_PASS. CI tokens and
 * cloud credentials in the caller's environment are not passed on.
 */
export function commandEnv(env: NodeJS.ProcessEnv = process.env): NodeJS.ProcessEnv {
  const extra = new Set((env["BF_VERIFY_ENV_PASS"] ?? "").split(",").map((x) => x.trim()).filter(Boolean));
  const out: NodeJS.ProcessEnv = {};
  for (const [k, v] of Object.entries(env)) {
    if (v === undefined) continue;
    if (COMMAND_ENV_ALLOW.has(k) || k.startsWith("LC_") || extra.has(k)) out[k] = v;
  }
  return out;
}

export function runPolicyCommand(command: string, cwd: string, timeoutMs: number): Promise<CommandRecord> {
  const started = Date.now();
  return new Promise((resolvePromise) => {
    execFile("sh", ["-c", command], { cwd, timeout: timeoutMs, maxBuffer: MAX_BUFFER, encoding: "utf8", env: commandEnv(), killSignal: "SIGKILL" }, (err, stdout, stderr) => {
      const durationMs = Date.now() - started;
      const out = typeof stdout === "string" ? stdout : "";
      const errText = typeof stderr === "string" ? stderr : "";
      let exitCode: number | null = 0;
      let signal: string | null = null;
      let timedOut = false;
      if (err) {
        const e = err as NodeJS.ErrnoException & { code?: number | string; signal?: string | null; killed?: boolean };
        exitCode = typeof e.code === "number" ? e.code : null;
        signal = e.signal ?? null;
        timedOut = e.killed === true && signal !== null && durationMs >= timeoutMs - 50;
        if (exitCode === null && signal === null) exitCode = 127;
      }
      resolvePromise({
        command,
        exitCode,
        signal,
        timedOut,
        durationMs,
        stdoutSha256: sha256(out),
        stderrSha256: sha256(errText),
        outputTail: safeTail(out + (errText ? "\n" + errText : "")),
      });
    });
  });
}

/**
 * The last lines of command output. A line that looks like a secret is
 * withheld (scanned as a config file, so plain NAME=value pairs count), and
 * the value of every remaining credential-named assignment is masked.
 */
export function safeTail(text: string): string {
  const lines = text.split(/\r?\n/);
  let tail = lines.slice(-TAIL_LINES);
  const flagged = new Set<number>();
  for (const f of scanSecrets("command-output.env", tail.join("\n"))) {
    const start = f.location?.startLine ?? 1;
    const end = f.location?.endLine ?? start;
    for (let n = start; n <= end; n++) flagged.add(n - 1);
  }
  tail = tail.map((l, i) => (flagged.has(i) ? "[line withheld: looked like a secret]" : redactSecretsInText(l, { aggressive: true })));
  const joined = tail.join("\n");
  return joined.length > TAIL_CHARS ? joined.slice(joined.length - TAIL_CHARS) : joined;
}
