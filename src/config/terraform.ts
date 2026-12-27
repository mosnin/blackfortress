// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// Terraform checks over a small HCL block reader: blocks with labels,
// attributes with raw value text, nested blocks, comments and heredocs.

import type { ConfigRule, Hit } from "./rule.js";

export const TF_RULES = {
  s3PublicAcl: {
    id: "BF-CONFIG-TF-S3-PUBLIC-ACL",
    title: "S3 bucket ACL grants public access",
    description: "The bucket ACL is public-read or public-read-write, so anyone on the internet can list or change objects.",
    severity: "high",
    cwe: ["CWE-732"],
    remediation: "Use acl = \"private\" and enable aws_s3_bucket_public_access_block.",
  },
  openIngress: {
    id: "BF-CONFIG-TF-OPEN-INGRESS",
    title: "Security group open to the internet on a sensitive port",
    description: "An ingress rule allows 0.0.0.0/0 or ::/0 to SSH, RDP or every port.",
    severity: "high",
    cwe: ["CWE-284"],
    remediation: "Restrict cidr_blocks to known networks, or reach hosts through a bastion, VPN or SSM Session Manager.",
  },
  rdsPublic: {
    id: "BF-CONFIG-TF-DB-PUBLIC",
    title: "Database is publicly accessible",
    description: "publicly_accessible = true gives the database instance a public endpoint.",
    severity: "high",
    cwe: ["CWE-284"],
    remediation: "Set publicly_accessible = false and connect through private networking.",
  },
  unencrypted: {
    id: "BF-CONFIG-TF-UNENCRYPTED-STORAGE",
    title: "Storage encryption disabled",
    description: "encrypted or storage_encrypted is explicitly false, so data at rest is not encrypted.",
    severity: "medium",
    cwe: ["CWE-311"],
    remediation: "Set encrypted = true (or storage_encrypted = true) and optionally a customer-managed KMS key.",
  },
  iamWildcard: {
    id: "BF-CONFIG-TF-IAM-WILDCARD",
    title: "IAM policy allows every action on every resource",
    description: "A policy statement grants Action \"*\" on Resource \"*\", which is full administrator access.",
    severity: "high",
    cwe: ["CWE-269"],
    remediation: "List the specific actions and resource ARNs the principal needs.",
    confidence: 0.85,
  },
  gcsPublic: {
    id: "BF-CONFIG-TF-GCS-PUBLIC",
    title: "Cloud Storage bucket granted to allUsers",
    description: "An IAM binding on the bucket includes allUsers or allAuthenticatedUsers, making it public.",
    severity: "high",
    cwe: ["CWE-732"],
    remediation: "Remove allUsers and allAuthenticatedUsers members and grant access to specific identities.",
  },
  azureBlobPublic: {
    id: "BF-CONFIG-TF-AZURE-BLOB-PUBLIC",
    title: "Storage account allows public blob access",
    description: "The storage account allows anonymous public access to blobs.",
    severity: "high",
    cwe: ["CWE-732"],
    remediation: "Set allow_nested_items_to_be_public (or allow_blob_public_access) = false.",
  },
  azureHttp: {
    id: "BF-CONFIG-TF-AZURE-HTTP-ALLOWED",
    title: "Storage account accepts plain HTTP",
    description: "HTTPS-only traffic is disabled on the storage account, so data can travel unencrypted.",
    severity: "medium",
    cwe: ["CWE-319"],
    remediation: "Set https_traffic_only_enabled (or enable_https_traffic_only) = true.",
  },
} satisfies Record<string, ConfigRule>;

export interface HclAttr {
  name: string;
  value: string;
  line: number;
}

export interface HclBlock {
  type: string;
  labels: string[];
  line: number;
  attrs: HclAttr[];
  blocks: HclBlock[];
  /** Raw text between the braces. */
  body: string;
}

/** Removes comments while keeping line structure and string contents. */
export function stripHclComments(text: string): string {
  let out = "";
  let i = 0;
  let inStr = false;
  while (i < text.length) {
    const c = text[i]!;
    if (inStr) {
      out += c;
      if (c === "\\" && i + 1 < text.length) {
        out += text[i + 1];
        i += 2;
        continue;
      }
      if (c === '"' || c === "\n") inStr = false;
      i++;
      continue;
    }
    if (c === '"') {
      inStr = true;
      out += c;
      i++;
      continue;
    }
    if (c === "#" || (c === "/" && text[i + 1] === "/")) {
      while (i < text.length && text[i] !== "\n") i++;
      continue;
    }
    if (c === "/" && text[i + 1] === "*") {
      i += 2;
      while (i < text.length && !(text[i] === "*" && text[i + 1] === "/")) {
        if (text[i] === "\n") out += "\n";
        i++;
      }
      i += 2;
      continue;
    }
    out += c;
    i++;
  }
  return out;
}

/** Parses top-level and nested blocks. Lenient: unknown syntax is skipped. */
export function parseHcl(text: string): HclBlock[] {
  const lines = stripHclComments(text).split("\n");
  const root: HclBlock = { type: "", labels: [], line: 0, attrs: [], blocks: [], body: "" };
  const stack: { block: HclBlock; bodyLines: string[] }[] = [{ block: root, bodyLines: [] }];
  let i = 0;
  while (i < lines.length) {
    const raw = lines[i]!;
    const t = raw.trim();
    const lineNo = i + 1;
    const top = stack[stack.length - 1]!;
    if (stack.length > 1) top.bodyLines.push(raw);
    i++;
    if (t === "") continue;
    const open = /^([A-Za-z_][\w-]*)((?:\s+"[^"]*"|\s+[A-Za-z_][\w-]*)*)\s*\{\s*(.*)$/.exec(t);
    if (open) {
      const labels = [...open[2]!.matchAll(/"([^"]*)"|([A-Za-z_][\w-]*)/g)].map((m) => m[1] ?? m[2]!);
      const block: HclBlock = { type: open[1]!, labels, line: lineNo, attrs: [], blocks: [], body: "" };
      top.block.blocks.push(block);
      const rest = open[3]!.trim();
      if (rest.endsWith("}")) {
        const inner = rest.slice(0, -1).trim();
        if (inner) {
          const a = /^([A-Za-z_][\w-]*)\s*=\s*(.*)$/.exec(inner);
          if (a) block.attrs.push({ name: a[1]!, value: a[2]!.trim(), line: lineNo });
        }
        block.body = inner;
      } else stack.push({ block, bodyLines: [] });
      continue;
    }
    if (t.startsWith("}")) {
      if (stack.length > 1) {
        const done = stack.pop()!;
        done.bodyLines.pop();
        done.block.body = done.bodyLines.join("\n");
        if (stack.length > 1) stack[stack.length - 1]!.bodyLines.push(...done.bodyLines, raw);
      }
      continue;
    }
    const attr = /^("?[A-Za-z_][\w-]*"?)\s*[=:]\s*(.*)$/.exec(t);
    if (attr) {
      let value = attr[2]!.trim();
      const heredoc = /^<<-?\s*([A-Za-z_]\w*)\s*$/.exec(value);
      if (heredoc) {
        const end = heredoc[1]!;
        const body: string[] = [];
        while (i < lines.length && lines[i]!.trim() !== end) {
          body.push(lines[i]!);
          if (stack.length > 1) top.bodyLines.push(lines[i]!);
          i++;
        }
        if (i < lines.length && stack.length > 1) top.bodyLines.push(lines[i]!);
        i++;
        value = body.join("\n");
      } else {
        while (!bracketsBalanced(value) && i < lines.length) {
          const next = lines[i]!;
          if (stack.length > 1) top.bodyLines.push(next);
          value += "\n" + next.trim();
          i++;
        }
      }
      top.block.attrs.push({ name: attr[1]!.replace(/"/g, ""), value, line: lineNo });
    }
  }
  while (stack.length > 1) {
    const done = stack.pop()!;
    done.block.body = done.bodyLines.join("\n");
  }
  return root.blocks;
}

function bracketsBalanced(s: string): boolean {
  let depth = 0;
  let inStr = false;
  for (let i = 0; i < s.length; i++) {
    const c = s[i]!;
    if (inStr) {
      if (c === "\\") i++;
      else if (c === '"') inStr = false;
      continue;
    }
    if (c === '"') inStr = true;
    else if (c === "[" || c === "{" || c === "(") depth++;
    else if (c === "]" || c === "}" || c === ")") depth--;
  }
  return depth <= 0;
}

function attr(b: HclBlock, name: string): HclAttr | undefined {
  return b.attrs.find((a) => a.name === name);
}

/** An attribute as the file has it, on one line. */
function quoted(a: HclAttr): string {
  return `${a.name} = ${a.value.replace(/\s+/g, " ")}`;
}

function unquote(v: string | undefined): string | undefined {
  if (v === undefined) return undefined;
  const t = v.trim();
  return t.startsWith('"') && t.endsWith('"') ? t.slice(1, -1) : t;
}

function isLiteral(a: HclAttr | undefined, expected: string): boolean {
  return a !== undefined && unquote(a.value)?.toLowerCase() === expected;
}

/** Every block in the tree, depth-first. */
function allBlocks(blocks: HclBlock[]): HclBlock[] {
  const out: HclBlock[] = [];
  const visit = (b: HclBlock): void => {
    out.push(b);
    b.blocks.forEach(visit);
  };
  blocks.forEach(visit);
  return out;
}

export function checkTerraform(text: string): Hit[] {
  const hits: Hit[] = [];
  const top = parseHcl(text);
  for (const r of top) {
    if (r.type !== "resource" && r.type !== "data") continue;
    const rtype = r.labels[0] ?? "";
    const id = `${rtype}.${r.labels[1] ?? ""}`;
    if (r.type === "resource") checkResource(r, rtype, id, hits);
    if (rtype === "aws_iam_policy_document") checkPolicyDocument(r, id, hits);
  }
  return hits;
}

function checkResource(r: HclBlock, rtype: string, id: string, hits: Hit[]): void {
  if (rtype === "aws_s3_bucket" || rtype === "aws_s3_bucket_acl") {
    const acl = attr(r, "acl");
    const v = unquote(acl?.value);
    if (acl && (v === "public-read" || v === "public-read-write")) {
      hits.push({ rule: TF_RULES.s3PublicAcl, line: acl.line, snippet: `acl = "${v}"`, matched: id });
    }
  }
  if (rtype === "aws_security_group") {
    for (const ing of r.blocks.filter((b) => b.type === "ingress")) checkIngress(ing, id, hits);
    for (const a of r.attrs.filter((x) => x.name === "ingress")) checkIngressAttr(a, id, hits);
  }
  if (rtype === "aws_security_group_rule" && isLiteral(attr(r, "type"), "ingress")) checkIngress(r, id, hits);
  if (rtype === "aws_vpc_security_group_ingress_rule") checkIngress(r, id, hits);
  if (/^aws_(db_instance|rds_cluster|rds_cluster_instance|redshift_cluster|dms_replication_instance)$/.test(rtype)) {
    const pa = attr(r, "publicly_accessible");
    if (isLiteral(pa, "true")) hits.push({ rule: TF_RULES.rdsPublic, line: pa!.line, snippet: "publicly_accessible = true", matched: id });
  }
  for (const b of allBlocks([r])) {
    for (const name of ["encrypted", "storage_encrypted"]) {
      const a = attr(b, name);
      if (isLiteral(a, "false")) hits.push({ rule: TF_RULES.unencrypted, line: a!.line, snippet: `${name} = false`, matched: `${id}:${b.type}:${name}` });
    }
  }
  if (/^aws_iam_(policy|role_policy|user_policy|group_policy)$/.test(rtype)) {
    const pol = attr(r, "policy");
    if (pol && hasWildcardStatement(pol.value)) hits.push({ rule: TF_RULES.iamWildcard, line: pol.line, anchor: true, snippet: "Action \"*\" on Resource \"*\"", matched: id });
  }
  if (/^google_storage_bucket_(iam_member|iam_binding|iam_policy|acl|access_control)$/.test(rtype)) {
    const m = /\ball(Authenticated)?Users\b/.exec(r.body);
    if (m) {
      const a = r.attrs.find((x) => x.value.includes(m[0])) ?? r.attrs[0];
      hits.push({ rule: TF_RULES.gcsPublic, line: a?.line ?? r.line, snippet: m[0], matched: `${id}:${m[0]}` });
    }
  }
  if (rtype === "azurerm_storage_account") {
    for (const name of ["allow_blob_public_access", "allow_nested_items_to_be_public"]) {
      const a = attr(r, name);
      if (isLiteral(a, "true")) hits.push({ rule: TF_RULES.azureBlobPublic, line: a!.line, snippet: `${name} = true`, matched: `${id}:${name}` });
    }
    for (const name of ["enable_https_traffic_only", "https_traffic_only_enabled"]) {
      const a = attr(r, name);
      if (isLiteral(a, "false")) hits.push({ rule: TF_RULES.azureHttp, line: a!.line, snippet: `${name} = false`, matched: `${id}:${name}` });
    }
  }
}

const OPEN_CIDR = /"(0\.0\.0\.0\/0|::\/0)"/;

function portRangeIsSensitive(from: number, to: number, protocol: string | undefined): boolean {
  if (protocol === "-1" || protocol === "all") return true;
  if (Number.isNaN(from) || Number.isNaN(to)) return false;
  if (from <= 0 && to >= 65535) return true;
  return [22, 3389].some((p) => from <= p && p <= to);
}

function checkIngress(b: HclBlock, id: string, hits: Hit[]): void {
  const cidrAttrs = ["cidr_blocks", "ipv6_cidr_blocks", "cidr_ipv4", "cidr_ipv6"].map((n) => attr(b, n)).filter((a): a is HclAttr => !!a);
  const open = cidrAttrs.find((a) => OPEN_CIDR.test(a.value));
  if (!open) return;
  const protocol = unquote(attr(b, "protocol")?.value ?? attr(b, "ip_protocol")?.value);
  const from = Number(unquote(attr(b, "from_port")?.value) ?? NaN);
  const to = Number(unquote(attr(b, "to_port")?.value) ?? NaN);
  const noPorts = attr(b, "from_port") === undefined && attr(b, "to_port") === undefined;
  if (portRangeIsSensitive(from, to, protocol) || (noPorts && protocol === "-1")) {
    const restsOn = ["type", "protocol", "ip_protocol", "from_port", "to_port"].flatMap((n) => attr(b, n) ?? []).map((a) => ({ line: a.line, text: quoted(a) }));
    hits.push({ rule: TF_RULES.openIngress, line: open.line, snippet: quoted(open), restsOn, matched: `${id}:${from}-${to}:${protocol ?? ""}`, detail: `Ports ${Number.isNaN(from) ? "all" : `${from}-${to}`}, protocol ${protocol ?? "unspecified"}.` });
  }
}

/** ingress = [ { ... } ] attribute form: checked with regexes over the object text. */
function checkIngressAttr(a: HclAttr, id: string, hits: Hit[]): void {
  for (const obj of a.value.split(/\}\s*,?\s*\{/)) {
    if (!OPEN_CIDR.test(obj)) continue;
    const from = Number(/from_port\s*=\s*"?(-?\d+)/.exec(obj)?.[1] ?? NaN);
    const to = Number(/to_port\s*=\s*"?(-?\d+)/.exec(obj)?.[1] ?? NaN);
    const protocol = /protocol\s*=\s*"([^"]*)"/.exec(obj)?.[1];
    if (portRangeIsSensitive(from, to, protocol)) hits.push({ rule: TF_RULES.openIngress, line: a.line, anchor: true, snippet: "ingress open to 0.0.0.0/0", matched: `${id}:${from}-${to}:${protocol ?? ""}` });
  }
}

/** Looks for a statement that pairs Action "*" with Resource "*" in JSON or jsonencode text. */
export function hasWildcardStatement(policy: string): boolean {
  const statements = policy.split(/(?=\{[^{}]*(?:"|\b)(?:Effect|Action|Sid)\b)/);
  return statements.some((s) => {
    const action = /(?<![A-Za-z])"?Action"?\s*[:=]\s*(?:\[\s*)?"\*"/.test(s);
    const resource = /(?<![A-Za-z])"?Resource"?\s*[:=]\s*(?:\[\s*)?"\*"/.test(s);
    const deny = /"?Effect"?\s*[:=]\s*"Deny"/.test(s);
    return action && resource && !deny;
  });
}

function checkPolicyDocument(d: HclBlock, id: string, hits: Hit[]): void {
  for (const st of d.blocks.filter((b) => b.type === "statement")) {
    if (isLiteral(attr(st, "effect"), "deny")) continue;
    const actions = attr(st, "actions");
    const resources = attr(st, "resources");
    if (actions && resources && /"\*"/.test(actions.value) && /"\*"/.test(resources.value)) {
      hits.push({ rule: TF_RULES.iamWildcard, line: actions.line, snippet: quoted(actions), restsOn: [{ line: resources.line, text: quoted(resources) }], matched: `${id}:${st.line}` });
    }
  }
}
