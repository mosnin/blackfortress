// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// SARIF 2.1.0 writer. The output is shaped for GitHub code scanning upload:
// relative artifact URIs only, startLine at least 1, one result per finding,
// rules deduplicated by ruleId and partial fingerprints for stable alerts.

import type { Finding, ScanResult, Severity } from "../model.js";
import { POLICY_FILE } from "../policy.js";
import { isAdvisory } from "../sca/download.js";
import {
  TOOL_DISPLAY_NAME,
  TOOL_INFORMATION_URI,
  catalogText,
  compareFindings,
  cweNumbers,
  encodeRelativeUri,
  numericSeverity,
  oneLine,
  packageLabel,
  severalVersions,
  toRelativePosix,
  truncate,
} from "./util.js";

export const SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json";
export const SARIF_FINGERPRINT_KEY = "blackfortress/v1";

export type SarifLevel = "error" | "warning" | "note" | "none";

export interface SarifRule {
  id: string;
  name: string;
  shortDescription: { text: string };
  fullDescription: { text: string };
  help: { text: string };
  helpUri?: string;
  defaultConfiguration: { level: SarifLevel };
  properties: { tags: string[]; "security-severity": string; precision?: string };
}

export interface SarifResult {
  ruleId: string;
  ruleIndex: number;
  level: SarifLevel;
  message: { text: string };
  locations: Array<{
    physicalLocation: {
      artifactLocation: { uri: string; uriBaseId: string };
      region?: { startLine: number; endLine?: number; startColumn?: number; snippet?: { text: string } };
    };
  }>;
  relatedLocations?: Array<SarifResult["locations"][number] & { id: number }>;
  partialFingerprints: Record<string, string>;
  suppressions?: Array<{ kind: "external" | "inSource"; status: "accepted"; justification: string }>;
  properties: Record<string, unknown>;
}

export interface SarifLog {
  $schema: string;
  version: "2.1.0";
  runs: Array<{
    tool: {
      driver: {
        name: string;
        informationUri: string;
        version: string;
        semanticVersion: string;
        rules: SarifRule[];
      };
    };
    originalUriBaseIds: Record<string, { description: { text: string } }>;
    invocations: Array<{
      executionSuccessful: boolean;
      toolExecutionNotifications: Array<{ level: SarifLevel; message: { text: string } }>;
    }>;
    results: SarifResult[];
    properties: Record<string, unknown>;
  }>;
}

export function sarifLevel(s: Severity): SarifLevel {
  if (s === "critical" || s === "high") return "error";
  if (s === "medium") return "warning";
  return "note";
}

function formatScore(n: number): string {
  return (Math.round(n * 10) / 10).toFixed(1);
}

function precision(confidence: number): string {
  if (confidence >= 0.9) return "very-high";
  if (confidence >= 0.7) return "high";
  if (confidence >= 0.4) return "medium";
  return "low";
}

function ruleTags(f: Finding): string[] {
  const tags = new Set<string>(["security", f.kind]);
  for (const n of cweNumbers(f.cwe)) {
    tags.add(`CWE-${n}`);
    tags.add(`external/cwe/cwe-${n}`);
  }
  return [...tags];
}

function helpText(f: Finding): string {
  const parts = [oneLine(f.description) || f.title];
  if (f.fix) {
    parts.push(`Fix: ${oneLine(f.fix.summary)}`);
    for (const c of f.fix.commands ?? []) parts.push(`  ${c}`);
  }
  return parts.join("\n");
}

function helpUri(f: Finding): string | undefined {
  if (!isAdvisory(f)) return undefined;
  if (!/^[A-Za-z0-9][A-Za-z0-9._:-]*$/.test(f.ruleId)) return undefined;
  return `https://osv.dev/vulnerability/${f.ruleId}`;
}

function buildRule(f: Finding): SarifRule {
  const rule: SarifRule = {
    id: f.ruleId,
    name: f.ruleId.replace(/[^A-Za-z0-9]+/g, "_"),
    shortDescription: { text: truncate(oneLine(f.title) || f.ruleId, 1000) },
    fullDescription: { text: truncate(oneLine(f.description) || oneLine(f.title) || f.ruleId, 1000) },
    help: { text: truncate(helpText(f), 4000) },
    defaultConfiguration: { level: sarifLevel(f.severity) },
    properties: { tags: ruleTags(f), "security-severity": formatScore(numericSeverity(f)), precision: precision(f.confidence) },
  };
  const uri = helpUri(f);
  if (uri) rule.helpUri = uri;
  return rule;
}

/** Merges a further finding of the same rule: keeps the highest severity, the union of tags and every distinct fix. */
function mergeRule(rule: SarifRule, f: Finding): void {
  const score = numericSeverity(f);
  if (score > Number(rule.properties["security-severity"])) {
    rule.properties["security-severity"] = formatScore(score);
    rule.defaultConfiguration.level = sarifLevel(f.severity);
  }
  for (const t of ruleTags(f)) if (!rule.properties.tags.includes(t)) rule.properties.tags.push(t);
  const help = helpText(f).split("\n").slice(1).join("\n");
  if (help && !rule.help.text.includes(help)) rule.help.text = truncate(`${rule.help.text}\n${help}`, 4000);
}

function resultLocation(f: Finding, root: string): SarifResult["locations"][number] {
  if (f.location) {
    const uri = encodeRelativeUri(toRelativePosix(f.location.path, root)) || POLICY_FILE;
    const region: NonNullable<SarifResult["locations"][number]["physicalLocation"]["region"]> = {
      startLine: positiveInt(f.location.startLine) ?? 1,
    };
    const end = positiveInt(f.location.endLine);
    if (end !== undefined && end >= region.startLine) region.endLine = end;
    const col = positiveInt(f.location.startColumn);
    if (col !== undefined) region.startColumn = col;
    if (f.location.snippet) region.snippet = { text: truncate(f.location.snippet, 500) };
    return { physicalLocation: { artifactLocation: { uri, uriBaseId: "%SRCROOT%" }, region } };
  }
  if (f.package) {
    const uri = encodeRelativeUri(toRelativePosix(f.package.manifest, root)) || POLICY_FILE;
    return { physicalLocation: { artifactLocation: { uri, uriBaseId: "%SRCROOT%" }, region: { startLine: 1 } } };
  }
  return { physicalLocation: { artifactLocation: { uri: POLICY_FILE, uriBaseId: "%SRCROOT%" }, region: { startLine: 1 } } };
}

function positiveInt(n: number | undefined): number | undefined {
  if (typeof n !== "number" || !Number.isFinite(n)) return undefined;
  const i = Math.floor(n);
  return i >= 1 ? i : undefined;
}

function resultMessage(f: Finding): string {
  let text = oneLine(f.title) || f.ruleId;
  const label = packageLabel(f);
  if (label) text += ` (${label})`;
  // With several installed versions the summary names a target for each one.
  if (severalVersions(f).length > 0 && f.fix) text += `. ${oneLine(f.fix.summary)}`;
  else if (f.fix?.targetVersion) text += `. Upgrade to ${f.fix.targetVersion}`;
  else if (f.fix?.summary) text += `. ${oneLine(f.fix.summary)}`;
  return truncate(text, 2000);
}

function resultProperties(f: Finding): Record<string, unknown> {
  const p: Record<string, unknown> = {
    kind: f.kind,
    severity: f.severity,
    confidence: f.confidence,
    source: f.source,
  };
  if (f.package) {
    p.package = {
      ecosystem: f.package.ecosystem,
      name: f.package.name,
      version: f.package.version,
      manifest: toRelativePosix(f.package.manifest),
      ...(f.package.direct !== undefined ? { direct: f.package.direct } : {}),
      ...(f.package.path ? { path: f.package.path } : {}),
      ...(f.package.affected ? { affected: f.package.affected } : {}),
    };
  }
  if (f.exploited) p.exploited = f.exploited;
  if (f.exposure) p.exposure = f.exposure;
  if (f.cvss) p.cvss = f.cvss;
  if (f.references && f.references.length) p.references = f.references;
  if (f.fix?.targetVersion) p.fixVersion = f.fix.targetVersion;
  if (f.status) p.status = f.status;
  return p;
}

/** Converts a scan result into a SARIF 2.1.0 log with a single run. */
export function toSarif(r: ScanResult): SarifLog {
  const findings = [...r.findings].sort(compareFindings);
  const rules: SarifRule[] = [];
  const ruleIndex = new Map<string, number>();
  const results: SarifResult[] = [];
  for (const f of findings) {
    let idx = ruleIndex.get(f.ruleId);
    if (idx === undefined) {
      idx = rules.length;
      ruleIndex.set(f.ruleId, idx);
      rules.push(buildRule(f));
    } else {
      mergeRule(rules[idx]!, f);
    }
    const res: SarifResult = {
      ruleId: f.ruleId,
      ruleIndex: idx,
      level: sarifLevel(f.severity),
      message: { text: resultMessage(f) },
      locations: [resultLocation(f, r.inputs.root)],
      partialFingerprints: { [SARIF_FINGERPRINT_KEY]: f.fingerprint },
      properties: resultProperties(f),
    };
    if (f.otherLocations?.length) {
      res.relatedLocations = f.otherLocations.map((location, i) => ({ id: i + 1, ...resultLocation({ ...f, location }, r.inputs.root) }));
    }
    if (f.suppressed) {
      res.suppressions = [
        {
          kind: f.suppressed.by === "inline" ? "inSource" : "external",
          status: "accepted",
          justification: truncate(oneLine(f.suppressed.reason), 1000),
        },
      ];
    }
    results.push(res);
  }
  const notifications = r.coverage
    .filter((c) => c.status === "failed" || c.status === "partial")
    .map((c) => ({
      level: (c.status === "failed" ? "error" : "warning") as SarifLevel,
      message: { text: truncate(`${c.scanner}: ${c.status}${c.detail ? ` (${oneLine(c.detail)})` : ""}`, 1000) },
    }));
  const catalog = r.inputs.prioritization?.exploited;
  if (catalog?.status === "unavailable" || catalog?.status === "stale") notifications.push({ level: "note", message: { text: truncate(oneLine(catalogText(catalog)), 1000) } });
  return {
    $schema: SARIF_SCHEMA,
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: TOOL_DISPLAY_NAME,
            informationUri: TOOL_INFORMATION_URI,
            version: r.tool.version,
            semanticVersion: r.tool.version,
            rules,
          },
        },
        originalUriBaseIds: { "%SRCROOT%": { description: { text: "The root of the scanned repository." } } },
        invocations: [
          {
            executionSuccessful: !r.coverage.some((c) => c.status === "failed"),
            toolExecutionNotifications: notifications,
          },
        ],
        results,
        properties: {
          verdict: r.verdict,
          failOn: r.failOn,
          ...(r.inputs.prioritization ? { prioritization: r.inputs.prioritization } : {}),
          inputSha256: r.inputs.inputSha256,
          resultSha256: r.resultSha256,
        },
      },
    ],
  };
}
