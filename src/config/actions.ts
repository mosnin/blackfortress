// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// GitHub Actions workflow checks.

import type { ConfigRule, Hit } from "./rule.js";
import type { YamlMap, YamlNode, YamlScalar } from "./yaml.js";
import { getPath, isFalse, isMap, mapEntry, mapGet, parseYaml, scalarText, seqItems } from "./yaml.js";

export const ACTIONS_RULES = {
  unpinnedAction: {
    id: "BF-CONFIG-GHA-UNPINNED-ACTION",
    title: "Action not pinned to a commit SHA",
    description: "A tag or branch reference can be moved by whoever controls the action repository, so the code that runs in this workflow can change without review.",
    severity: "medium",
    cwe: ["CWE-829"],
    remediation: "Pin the action to a full 40-character commit SHA and keep the version in a trailing comment (uses: owner/repo@<sha> # v1.2.3).",
  },
  prtCheckout: {
    id: "BF-CONFIG-GHA-PRT-CHECKOUT",
    title: "pull_request_target checks out untrusted pull request code",
    description: "The workflow runs on pull_request_target, which has a write token and secrets, and checks out the pull request head. Code from any fork then runs with those privileges.",
    severity: "critical",
    cwe: ["CWE-829", "CWE-94"],
    remediation: "Use the pull_request trigger for building untrusted code, or split the job so that privileged steps never run code from the pull request head.",
  },
  scriptInjection: {
    id: "BF-CONFIG-GHA-SCRIPT-INJECTION",
    title: "Untrusted event data interpolated into a script",
    description: "An attacker-controlled value from the triggering event is expanded with ${{ }} directly into a shell or script, so crafted titles, branch names or messages execute as code.",
    severity: "high",
    cwe: ["CWE-94", "CWE-78"],
    remediation: "Pass the value through an environment variable (env: TITLE: ${{ ... }}) and reference it as \"$TITLE\" in the script.",
  },
  writeAll: {
    id: "BF-CONFIG-GHA-WRITE-ALL",
    title: "Workflow grants write-all permissions",
    description: "permissions: write-all gives the GITHUB_TOKEN write access to every scope.",
    severity: "low",
    cwe: ["CWE-250"],
    remediation: "Grant only the scopes the job needs, for example permissions: { contents: read }.",
  },
  noPermissions: {
    id: "BF-CONFIG-GHA-NO-PERMISSIONS",
    title: "Workflow does not declare token permissions",
    description: "Without a top-level permissions block the GITHUB_TOKEN gets the repository default, which may be read-write.",
    severity: "low",
    cwe: ["CWE-250"],
    remediation: "Add a top-level permissions block with the least privilege needed (permissions: contents: read).",
    confidence: 0.8,
  },
  secretEcho: {
    id: "BF-CONFIG-GHA-SECRET-ECHO",
    title: "Secret printed in a run step",
    description: "A step echoes a secret expression. Masking is best effort and transformed values leak into logs.",
    severity: "medium",
    cwe: ["CWE-532"],
    remediation: "Do not print secrets; pass them to tools through environment variables.",
  },
  persistCredentials: {
    id: "BF-CONFIG-GHA-PERSIST-CREDENTIALS",
    title: "Checkout persists credentials in a workflow that runs untrusted code",
    description: "actions/checkout stores the token in .git/config by default, where later steps that run untrusted code can read it.",
    severity: "low",
    cwe: ["CWE-522"],
    remediation: "Set with: persist-credentials: false on actions/checkout.",
  },
} satisfies Record<string, ConfigRule>;

export function isWorkflowPath(path: string): boolean {
  return /(^|\/)\.github\/workflows\/[^/]+\.ya?ml$/i.test(path);
}

const SHA40 = /^[0-9a-f]{40}$/i;
const UNTRUSTED_EXPR =
  /\bgithub\.event\.(?:issue|pull_request|comment|review|review_comment|head_commit|commits|discussion|pages)\b[\w.[\]*'"-]*?\.(?:title|body|message|name|ref|label|email|page_name)\b|\bgithub\.head_ref\b/;
const PR_HEAD_REF = /github\.event\.pull_request\.head\.(ref|sha|repo)|github\.head_ref|refs\/pull\//;

interface Step {
  node: YamlMap;
  line: number;
}

export function checkWorkflow(text: string): Hit[] {
  const doc = parseYaml(text)[0];
  if (!isMap(doc)) return [];
  const hits: Hit[] = [];
  const triggers = workflowTriggers(doc);
  const jobs = mapGet(doc, "jobs");
  const allSteps: Step[] = [];
  const jobNodes: YamlMap[] = [];
  if (isMap(jobs)) {
    for (const j of jobs.entries) {
      if (!isMap(j.value)) continue;
      jobNodes.push(j.value);
      for (const s of seqItems(mapGet(j.value, "steps"))) if (isMap(s)) allSteps.push({ node: s, line: s.line });
      checkUses(mapGet(j.value, "uses"), hits);
      const perm = mapEntry(j.value, "permissions");
      if (perm && scalarText(perm.value) === "write-all") hits.push({ rule: ACTIONS_RULES.writeAll, line: perm.keyLine, snippet: "permissions: write-all", matched: `job:${j.key}` });
    }
  }
  const topPerm = mapEntry(doc, "permissions");
  if (topPerm && scalarText(topPerm.value) === "write-all") {
    hits.push({ rule: ACTIONS_RULES.writeAll, line: topPerm.keyLine, snippet: "permissions: write-all", matched: "top" });
  } else if (!topPerm && jobNodes.length > 0 && !jobNodes.every((j) => mapEntry(j, "permissions"))) {
    hits.push({ rule: ACTIONS_RULES.noPermissions, line: 1, anchor: true, matched: "top" });
  }
  const checksOutHead = allSteps.some((s) => isCheckout(s.node) && checkoutsHead(s.node));
  if (triggers.has("pull_request_target")) {
    for (const s of allSteps) {
      if (isCheckout(s.node) && checkoutsHead(s.node)) {
        hits.push({ rule: ACTIONS_RULES.prtCheckout, line: s.line, anchor: true, snippet: "actions/checkout with pull request head ref", matched: `step:${s.line}` });
      }
    }
  }
  const untrusted = triggers.has("pull_request_target") || triggers.has("workflow_run") || triggers.has("issue_comment") || checksOutHead;
  for (const s of allSteps) {
    checkUses(mapGet(s.node, "uses"), hits);
    const run = mapGet(s.node, "run");
    if (run) checkScript(run, hits, true);
    if (/^actions\/github-script@/.test(scalarText(mapGet(s.node, "uses")) ?? "")) {
      const script = getPath(s.node, ["with", "script"]);
      if (script) checkScript(script, hits, false);
    }
    if (untrusted && isCheckout(s.node) && !isFalse(getPath(s.node, ["with", "persist-credentials"]))) {
      hits.push({ rule: ACTIONS_RULES.persistCredentials, line: s.line, anchor: true, snippet: scalarText(mapGet(s.node, "uses")) ?? "actions/checkout", matched: `step:${s.line}` });
    }
  }
  return hits;
}

/** Names of the events that trigger the workflow. */
export function workflowTriggers(doc: YamlMap): Set<string> {
  const on = mapGet(doc, "on") ?? mapGet(doc, "true");
  const out = new Set<string>();
  if (!on) return out;
  if (on.kind === "scalar" && on.value) out.add(on.value);
  else if (on.kind === "seq") for (const i of on.items) {
    const t = scalarText(i);
    if (t) out.add(t);
  }
  else if (on.kind === "map") for (const e of on.entries) out.add(e.key);
  return out;
}

function isCheckout(step: YamlMap): boolean {
  return /^actions\/checkout@/i.test(scalarText(mapGet(step, "uses")) ?? "");
}

function checkoutsHead(step: YamlMap): boolean {
  const ref = scalarText(getPath(step, ["with", "ref"])) ?? "";
  const repo = scalarText(getPath(step, ["with", "repository"])) ?? "";
  return PR_HEAD_REF.test(ref) || /github\.event\.pull_request\.head\.repo/.test(repo);
}

function checkUses(node: YamlNode | undefined, hits: Hit[]): void {
  const uses = scalarText(node);
  if (!uses || !node) return;
  if (uses.startsWith("./") || uses.startsWith("docker://")) return;
  const at = uses.lastIndexOf("@");
  const target = at < 0 ? uses : uses.slice(0, at);
  const ref = at < 0 ? "" : uses.slice(at + 1);
  if (SHA40.test(ref)) return;
  const owner = target.split("/")[0]?.toLowerCase() ?? "";
  const firstParty = owner === "actions" || owner === "github";
  hits.push({
    rule: ACTIONS_RULES.unpinnedAction,
    line: node.line,
    snippet: `uses: ${uses}`,
    matched: target,
    severity: firstParty ? "low" : "medium",
    detail: ref ? `${target} is referenced by ${ref}.` : `${target} has no ref.`,
  });
}

function checkScript(node: YamlNode, hits: Hit[], shell: boolean): void {
  if (node.kind !== "scalar" || node.value === null) return;
  const src = (node as YamlScalar).source ?? node.value;
  const lines = src.split("\n");
  lines.forEach((l, i) => {
    const line = node.line + i;
    for (const m of l.matchAll(/\$\{\{([^}]*)\}\}/g)) {
      const expr = m[1]!;
      if (UNTRUSTED_EXPR.test(expr)) {
        hits.push({ rule: ACTIONS_RULES.scriptInjection, line, snippet: l, matched: expr.trim(), detail: `Expression: \${{${expr}}}.` });
      }
    }
    if (shell && /(^|[\s;&|(])(echo|printf)\b/.test(l) && /\$\{\{\s*secrets\.\w+/.test(l) && !l.includes("::add-mask::")) {
      hits.push({ rule: ACTIONS_RULES.secretEcho, line, snippet: l, matched: l });
    }
  });
}
