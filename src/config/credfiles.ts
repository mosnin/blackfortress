// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// Package manager and network credential files committed with literal
// secrets: .npmrc, .pypirc, .netrc. Snippets are always redacted.

import type { ConfigRule, Hit } from "./rule.js";
import { redactValue } from "./rule.js";

export const CRED_RULES = {
  npmrc: {
    id: "BF-CONFIG-NPMRC-AUTH-TOKEN",
    title: "Registry credential committed in .npmrc",
    description: "The .npmrc file contains a literal registry auth token or password. Anyone with read access to the repository can publish or read private packages.",
    severity: "critical",
    cwe: ["CWE-798"],
    remediation: "Revoke the token, remove it from the file and history, and reference an environment variable instead (_authToken=${NPM_TOKEN}).",
  },
  pypirc: {
    id: "BF-CONFIG-PYPIRC-PASSWORD",
    title: "Package index credential committed in .pypirc",
    description: "The .pypirc file contains a literal password or API token for a package index.",
    severity: "critical",
    cwe: ["CWE-798"],
    remediation: "Revoke the token, remove the file from the repository, and supply credentials through TWINE_PASSWORD or a keyring.",
  },
  netrc: {
    id: "BF-CONFIG-NETRC-PASSWORD",
    title: "Credential committed in .netrc",
    description: "The .netrc file contains a literal password used for automatic login to a host.",
    severity: "critical",
    cwe: ["CWE-798"],
    remediation: "Revoke the credential, remove the file from the repository and keep .netrc only in the home directory.",
  },
} satisfies Record<string, ConfigRule>;

export type CredFileKind = "npmrc" | "pypirc" | "netrc";

export function credFileKind(path: string): CredFileKind | undefined {
  const base = path.slice(path.lastIndexOf("/") + 1).toLowerCase();
  if (base === ".npmrc") return "npmrc";
  if (base === ".pypirc") return "pypirc";
  if (base === ".netrc" || base === "_netrc") return "netrc";
  return undefined;
}

function isLiteralSecret(v: string): boolean {
  const t = v.trim().replace(/^["']|["']$/g, "");
  if (t.length < 4) return false;
  if (/\$\{?[A-Za-z_]\w*\}?|%[A-Za-z_]\w*%/.test(t)) return false;
  if (/^(<.*>|x+|\*+|changeme|your[-_]?token.*|token|password)$/i.test(t)) return false;
  return true;
}

export function checkCredFile(kind: CredFileKind, text: string): Hit[] {
  const hits: Hit[] = [];
  const lines = text.split(/\r?\n/);
  let section = "";
  lines.forEach((raw, i) => {
    const line = raw.trim();
    if (line === "" || line.startsWith("#") || line.startsWith(";")) return;
    const sec = /^\[([^\]]+)\]$/.exec(line);
    if (sec) section = sec[1]!;
    const machine = /(?:^|\s)(machine\s+\S+|default)(?:\s|$)/.exec(line);
    if (kind === "netrc" && machine) section = machine[1]!;
    if (kind === "npmrc") {
      const m = /^(.*?:)?(_authToken|_auth|_password)\s*=\s*(.+)$/.exec(line);
      if (m && isLiteralSecret(m[3]!)) {
        hits.push({ rule: CRED_RULES.npmrc, line: i + 1, snippet: `${m[1] ?? ""}${m[2]}=${redactValue(m[3]!.trim())}`, matched: `${m[1] ?? ""}${m[2]}` });
      }
    } else if (kind === "pypirc") {
      const m = /^(password)\s*[=:]\s*(.+)$/i.exec(line);
      if (m && isLiteralSecret(m[2]!)) hits.push({ rule: CRED_RULES.pypirc, line: i + 1, snippet: `password = ${redactValue(m[2]!.trim())}`, matched: `password:${section}` });
    } else {
      const tokens = line.split(/\s+/);
      for (let t = 0; t < tokens.length - 1; t++) {
        if (tokens[t] === "password" && isLiteralSecret(tokens[t + 1]!)) {
          hits.push({ rule: CRED_RULES.netrc, line: i + 1, snippet: `password ${redactValue(tokens[t + 1]!)}`, matched: `password:${section}` });
        }
      }
    }
  });
  return hits;
}
