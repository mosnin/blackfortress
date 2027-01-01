// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// Dockerfile checks. Instructions are joined across backslash continuations
// and checked one at a time; the user check looks at the final build stage.

import type { ConfigRule, Hit } from "./rule.js";
import { imageTagProblem, redactValue } from "./rule.js";

export const DOCKER_RULES = {
  rootUser: {
    id: "BF-CONFIG-DOCKER-ROOT-USER",
    title: "Container runs as root",
    description: "The final stage of this Dockerfile has no USER instruction, or its last USER is root, so the container process runs with root privileges.",
    severity: "medium",
    cwe: ["CWE-250"],
    remediation: "Create an unprivileged user and add a USER instruction (for example USER 10001) near the end of the final stage.",
  },
  unpinnedImage: {
    id: "BF-CONFIG-DOCKER-UNPINNED-IMAGE",
    title: "Base image is not pinned",
    description: "The FROM image uses the latest tag or no tag, so builds pull whatever the registry serves at that moment.",
    severity: "medium",
    cwe: ["CWE-1357"],
    remediation: "Pin the base image to a specific version and, ideally, a digest (image:1.2.3@sha256:...).",
  },
  addRemote: {
    id: "BF-CONFIG-DOCKER-ADD-REMOTE",
    title: "ADD fetches a remote URL",
    description: "ADD with a URL downloads content at build time without integrity verification.",
    severity: "medium",
    cwe: ["CWE-494"],
    remediation: "Download with a pinned checksum (ADD --checksum=sha256:... or RUN curl plus sha256sum -c) or COPY a vendored file.",
  },
  curlPipeShell: {
    id: "BF-CONFIG-DOCKER-CURL-PIPE-SHELL",
    title: "Remote script piped to a shell",
    description: "A RUN instruction downloads a script and pipes it straight into a shell, executing unverified remote code during the build.",
    severity: "high",
    cwe: ["CWE-494"],
    remediation: "Download the script to a file, verify its checksum or signature, then run it.",
  },
  aptRecommends: {
    id: "BF-CONFIG-DOCKER-APT-RECOMMENDS",
    title: "apt-get install without --no-install-recommends",
    description: "apt-get install pulls recommended packages by default, which enlarges the image and its attack surface.",
    severity: "info",
    remediation: "Add --no-install-recommends to apt-get install.",
    confidence: 0.95,
  },
  secretEnv: {
    id: "BF-CONFIG-DOCKER-SECRET-IN-ENV",
    title: "Secret baked into ENV or ARG",
    description: "An ENV or ARG whose name suggests a credential has a literal value. It is stored in the image layers and visible with docker history.",
    severity: "high",
    cwe: ["CWE-798"],
    remediation: "Remove the literal value; pass secrets at runtime or use BuildKit secret mounts (RUN --mount=type=secret).",
    confidence: 0.8,
  },
  sudo: {
    id: "BF-CONFIG-DOCKER-SUDO",
    title: "sudo used in a RUN instruction",
    description: "sudo in a Dockerfile usually means the image ships sudo and relies on privilege switching inside the container.",
    severity: "low",
    cwe: ["CWE-250"],
    remediation: "Run privileged steps before switching USER, and do not install sudo in the image.",
  },
} satisfies Record<string, ConfigRule>;

export interface DockerInstruction {
  line: number;
  keyword: string;
  args: string;
}

export function isDockerfilePath(path: string): boolean {
  const base = path.slice(path.lastIndexOf("/") + 1);
  return /^(Dockerfile|Containerfile)(\..+)?$/i.test(base) || /\.(dockerfile|containerfile)$/i.test(base);
}

/** Splits a Dockerfile into instructions, joining continuation lines. */
export function parseDockerfile(text: string): DockerInstruction[] {
  const lines = text.split(/\r?\n/);
  const out: DockerInstruction[] = [];
  /** The last line with each text, as it is and without tabs in front. */
  let ends: Map<string, number>[] | undefined;
  let buf = "";
  let start = 0;
  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i]!;
    const t = raw.trim();
    if (buf === "" && (t === "" || t.startsWith("#"))) continue;
    if (buf !== "" && t.startsWith("#")) continue;
    if (buf === "") start = i + 1;
    if (t.endsWith("\\")) {
      buf += t.slice(0, -1) + " ";
      continue;
    }
    buf += t;
    // The lines of a here document belong to the instruction. Without its end there is none.
    for (const m of /^(?:RUN|COPY|ADD)\s/i.test(buf) ? buf.matchAll(/(?<=\s)\d*<<(-?)(["']?)([A-Za-z_][\w.-]*)\2(?=\s|$)/g) : []) {
      ends ??= [new Map(lines.map((l, n) => [l, n])), new Map(lines.map((l, n) => [l.replace(/^\t+/, ""), n]))];
      if ((ends[m[1] ? 1 : 0]!.get(m[3]!) ?? -1) <= i) break;
      let end = i + 1;
      while ((m[1] ? lines[end]!.replace(/^\t+/, "") : lines[end]) !== m[3]) end++;
      if (/^RUN/i.test(buf)) buf += lines.slice(i + 1, end).map((l) => `; ${l.trim()}`).join("");
      i = end;
    }
    pushInstruction(out, buf, start);
    buf = "";
  }
  if (buf.trim() !== "") pushInstruction(out, buf, start);
  return out;
}

function pushInstruction(out: DockerInstruction[], text: string, line: number): void {
  const m = /^(\S+)\s*(.*)$/s.exec(text.trim());
  if (!m) return;
  out.push({ line, keyword: m[1]!.toUpperCase(), args: m[2]!.trim() });
}

const SECRET_NAME = /(PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|(^|_)KEY$)/i;
const PUBLIC_KEY_NAME = /(GPG|PGP|PUBLIC|PUB_|_PUB$|FINGERPRINT|KEYRING|KEY_?ID|KEY_?(PATH|FILE|URL|SERVER)|TOKEN_?(PATH|FILE|URL))/i;

export function checkDockerfile(text: string): Hit[] {
  const ins = parseDockerfile(text);
  const hits: Hit[] = [];
  const stageNames = new Set<string>();
  let lastFrom: DockerInstruction | undefined;
  let lastUser: DockerInstruction | undefined;
  let currentStage: string | undefined;
  const stageUsers = new Map<string, DockerInstruction | undefined>();
  for (const i of ins) {
    switch (i.keyword) {
      case "FROM": {
        const { image, alias } = fromParts(i.args);
        lastFrom = i;
        lastUser = stageNames.has(image.toLowerCase()) ? stageUsers.get(image.toLowerCase()) : undefined;
        checkFrom(i, stageNames, hits);
        currentStage = alias?.toLowerCase();
        if (currentStage) stageUsers.set(currentStage, lastUser);
        break;
      }
      case "USER":
        lastUser = i;
        if (currentStage) stageUsers.set(currentStage, lastUser);
        break;
      case "ADD":
        checkAdd(i, hits);
        break;
      case "RUN":
        checkRun(i, hits);
        break;
      case "ENV":
      case "ARG":
        checkEnv(i, hits);
        break;
    }
  }
  if (lastFrom) {
    const user = lastUser?.args.replace(/^--\S+\s+/, "").trim().split(/\s+/)[0] ?? "";
    const rootUser = /^(root|0)(:.*)?$/.test(user);
    if (!lastUser) {
      hits.push({ rule: DOCKER_RULES.rootUser, line: lastFrom.line, anchor: true, snippet: `FROM ${lastFrom.args}`, matched: "no-user", detail: "No USER instruction follows the last FROM." });
    } else if (rootUser) {
      hits.push({ rule: DOCKER_RULES.rootUser, line: lastUser.line, anchor: true, snippet: `USER ${lastUser.args}`, matched: "user-root" });
    }
  }
  return hits;
}

function fromParts(args: string): { image: string; alias: string | undefined } {
  const parts = args.split(/\s+/).filter((p) => !p.startsWith("--"));
  const asIdx = parts.findIndex((p) => p.toUpperCase() === "AS");
  return { image: parts[0] ?? "", alias: asIdx >= 0 ? parts[asIdx + 1] : undefined };
}

function checkFrom(i: DockerInstruction, stageNames: Set<string>, hits: Hit[]): void {
  const { image, alias } = fromParts(i.args);
  if (!stageNames.has(image.toLowerCase())) {
    const problem = imageTagProblem(image);
    if (problem) {
      hits.push({
        rule: DOCKER_RULES.unpinnedImage,
        line: i.line,
        snippet: `FROM ${i.args}`,
        matched: image,
        detail: problem === "latest" ? `Image ${image} uses the latest tag.` : `Image ${image} has no tag.`,
      });
    }
  }
  if (alias) stageNames.add(alias.toLowerCase());
}

function checkAdd(i: DockerInstruction, hits: Hit[]): void {
  const parts = i.args.replace(/^\[|\]$/g, "").split(/[\s,]+/).map((p) => p.replace(/^"|"$/g, ""));
  const hasChecksum = parts.some((p) => p.startsWith("--checksum="));
  const srcs = parts.filter((p) => !p.startsWith("--")).slice(0, -1);
  const remote = srcs.find((s) => /^(https?|ftp):\/\//i.test(s));
  if (remote && !hasChecksum) hits.push({ rule: DOCKER_RULES.addRemote, line: i.line, snippet: `ADD ${i.args}`, matched: remote });
}

/** True when a command line downloads with curl or wget and pipes into a shell. */
export function pipesRemoteToShell(cmd: string): boolean {
  return /\b(curl|wget)\b[^|;&]*\|\s*(sudo\s+(-\S+\s+)*)?(\/usr\/bin\/env\s+)?(\/bin\/|\/usr\/bin\/)?(sh|bash|zsh|dash|ash|ksh|python3?|perl|ruby|node)\b/.test(cmd);
}

function checkRun(i: DockerInstruction, hits: Hit[]): void {
  const cmd = i.args;
  if (pipesRemoteToShell(cmd)) hits.push({ rule: DOCKER_RULES.curlPipeShell, line: i.line, snippet: `RUN ${cmd}`, matched: cmd });
  for (const seg of cmd.split(/&&|;|\|\|/)) {
    if (/\bapt-get\s+(?:\S+\s+)*install\b/.test(seg) && !/--no-install-recommends\b/.test(seg)) {
      hits.push({ rule: DOCKER_RULES.aptRecommends, line: i.line, snippet: seg.trim(), matched: seg });
    }
  }
  if (/(^|[\s;&|(])sudo\s/.test(cmd)) hits.push({ rule: DOCKER_RULES.sudo, line: i.line, snippet: `RUN ${cmd}`, matched: cmd });
}

/** Parses ENV/ARG arguments into name/value pairs. ARG without a default has value undefined. */
export function parseAssignments(keyword: string, args: string): { name: string; value: string | undefined }[] {
  const out: { name: string; value: string | undefined }[] = [];
  const tokens = tokenize(args);
  if (keyword === "ENV" && tokens.length >= 2 && !tokens[0]!.includes("=")) {
    out.push({ name: tokens[0]!, value: tokens.slice(1).join(" ") });
    return out;
  }
  for (const t of tokens) {
    const eq = t.indexOf("=");
    if (eq < 0) out.push({ name: t, value: undefined });
    else out.push({ name: t.slice(0, eq), value: t.slice(eq + 1) });
  }
  return out;
}

function tokenize(s: string): string[] {
  const out: string[] = [];
  let cur = "";
  let quote: string | null = null;
  for (let i = 0; i < s.length; i++) {
    const c = s[i]!;
    if (quote) {
      if (c === "\\" && quote === '"' && i + 1 < s.length) {
        cur += s[++i];
        continue;
      }
      if (c === quote) quote = null;
      else cur += c;
      continue;
    }
    if (c === '"' || c === "'") {
      quote = c;
      continue;
    }
    if (/\s/.test(c)) {
      if (cur !== "") out.push(cur);
      cur = "";
      continue;
    }
    cur += c;
  }
  if (cur !== "") out.push(cur);
  return out;
}

function checkEnv(i: DockerInstruction, hits: Hit[]): void {
  const pairs = parseAssignments(i.keyword, i.args);
  const sign = i.args.startsWith(`${pairs[0]?.name}=`) ? "=" : " ";
  for (const [n, { name, value }] of pairs.entries()) {
    if (value === undefined || value.trim() === "") continue;
    if (!SECRET_NAME.test(name) || PUBLIC_KEY_NAME.test(name)) continue;
    if (/^\$\{?\w+\}?$/.test(value.trim())) continue;
    if (/^(changeme|change_me|placeholder|xxx+|<.*>|none|null|false|true)$/i.test(value.trim())) continue;
    hits.push({ rule: DOCKER_RULES.secretEnv, line: i.line, snippet: `${n === 0 ? `${i.keyword} ` : ""}${name}${sign}${redactValue(value)}`, matched: `${i.keyword}:${name}`, detail: `Variable ${name} has a literal value.` });
  }
}
