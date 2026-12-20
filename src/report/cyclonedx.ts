// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// CycloneDX 1.6 JSON writer: an SBOM of the discovered packages plus a VEX
// style vulnerabilities section built from dependency findings.

import { basename } from "node:path";
import type { Finding, PackageRef, ScanResult, Severity } from "../model.js";
import { canonicalJson, sha256 } from "../hash.js";
import { purlFor, purlParts } from "./purl.js";
import { TOOL_DISPLAY_NAME, TOOL_INFORMATION_URI, cweNumbers } from "./util.js";

export interface CdxComponent {
  type: "library" | "application";
  "bom-ref": string;
  name: string;
  group?: string;
  version?: string;
  purl?: string;
  licenses?: Array<{ expression: string }>;
  properties?: Array<{ name: string; value: string }>;
}

export interface CdxRating {
  score?: number;
  severity: Severity | "none" | "unknown";
  method: "CVSSv2" | "CVSSv3" | "CVSSv31" | "CVSSv4" | "other";
  vector?: string;
  source?: { name: string; url?: string };
}

export type CdxAnalysisState = "resolved" | "resolved_with_pedigree" | "exploitable" | "in_triage" | "false_positive" | "not_affected";

export interface CdxVulnerability {
  "bom-ref": string;
  id: string;
  source: { name: string; url: string };
  references?: Array<{ id: string; source: { name: string; url: string } }>;
  ratings: CdxRating[];
  cwes?: number[];
  description: string;
  recommendation?: string;
  affects: Array<{ ref: string; versions?: Array<{ version: string; status: "affected" | "unaffected" | "unknown" }> }>;
  analysis: { state: CdxAnalysisState; detail?: string };
  properties?: Array<{ name: string; value: string }>;
}

export interface CycloneDxBom {
  $schema: string;
  bomFormat: "CycloneDX";
  specVersion: "1.6";
  serialNumber: string;
  version: number;
  metadata: {
    timestamp: string;
    tools: { components: Array<{ type: "application"; name: string; version: string; externalReferences?: Array<{ type: string; url: string }> }> };
    component: CdxComponent;
  };
  components: CdxComponent[];
  vulnerabilities: CdxVulnerability[];
}

export const CYCLONEDX_SCHEMA = "http://cyclonedx.org/schema/bom-1.6.schema.json";

/** A deterministic RFC 4122 shaped UUID (version nibble 5, variant 10) derived from a hex digest. */
export function uuidFromHex(hex: string): string {
  const h = (hex.replace(/[^0-9a-f]/gi, "").toLowerCase() + "0".repeat(32)).slice(0, 32);
  const variant = ((parseInt(h[16]!, 16) & 0x3) | 0x8).toString(16);
  const v = h.slice(0, 12) + "5" + h.slice(13, 16) + variant + h.slice(17);
  return `${v.slice(0, 8)}-${v.slice(8, 12)}-${v.slice(12, 16)}-${v.slice(16, 20)}-${v.slice(20, 32)}`;
}

function serialNumber(r: ScanResult): string {
  const base = /^[0-9a-f]{32,}$/i.test(r.resultSha256) ? r.resultSha256 : sha256(canonicalJson({ ...r, resultSha256: "" }));
  return "urn:uuid:" + uuidFromHex(base);
}

function componentFor(pkg: PackageRef): CdxComponent {
  const purl = purlFor(pkg);
  const parts = purlParts(pkg.ecosystem, pkg.name);
  const c: CdxComponent = { type: "library", "bom-ref": purl, name: parts.name, purl };
  if (parts.namespace) c.group = parts.namespace;
  if (pkg.version) c.version = pkg.version;
  if (pkg.license) c.licenses = [{ expression: pkg.license }];
  const props: Array<{ name: string; value: string }> = [{ name: "blackfortress:manifest", value: pkg.manifest }];
  if (pkg.direct !== undefined) props.push({ name: "blackfortress:direct", value: String(pkg.direct) });
  c.properties = props;
  return c;
}

function ratingMethod(version: string): CdxRating["method"] {
  if (version.startsWith("4")) return "CVSSv4";
  if (version === "3.1") return "CVSSv31";
  if (version.startsWith("3")) return "CVSSv3";
  if (version.startsWith("2")) return "CVSSv2";
  return "other";
}

function osvUrl(id: string): string {
  return `https://osv.dev/vulnerability/${encodeURIComponent(id)}`;
}

function analysisFor(f: Finding): CdxVulnerability["analysis"] {
  if (!f.suppressed) return { state: "in_triage" };
  const reason = f.suppressed.reason;
  if (/false[\s_-]*positive/i.test(reason)) return { state: "false_positive", detail: reason };
  return { state: "not_affected", detail: reason };
}

function vulnerabilityFor(f: Finding & { package: PackageRef }): CdxVulnerability {
  const ref = purlFor(f.package);
  const ratings: CdxRating[] = [];
  if (f.cvss) {
    const method = ratingMethod(f.cvss.version);
    const rating: CdxRating = { severity: f.severity, method };
    if (Number.isFinite(f.cvss.score)) rating.score = f.cvss.score;
    if (f.cvss.vector) rating.vector = f.cvss.vector;
    ratings.push(rating);
  } else {
    ratings.push({ severity: f.severity, method: "other" });
  }
  const aliases = (f.references ?? []).filter((x) => x !== f.ruleId && /^[A-Z][A-Z0-9]*-[A-Za-z0-9._:-]+$/.test(x) && !/^CWE-/i.test(x));
  const v: CdxVulnerability = {
    "bom-ref": f.fingerprint,
    id: f.ruleId,
    source: { name: "OSV", url: osvUrl(f.ruleId) },
    ratings,
    description: f.description || f.title,
    affects: [{ ref, versions: [{ version: f.package.version, status: "affected" }] }],
    analysis: analysisFor(f),
  };
  if (aliases.length) v.references = [...new Set(aliases)].map((id) => ({ id, source: { name: "OSV", url: osvUrl(id) } }));
  const cwes = cweNumbers(f.cwe);
  if (cwes.length) v.cwes = cwes;
  if (f.fix?.summary) v.recommendation = f.fix.summary;
  v.properties = [{ name: "blackfortress:source", value: f.source }];
  return v;
}

function cmp(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

/** Converts a scan result into a CycloneDX 1.6 JSON BOM. */
export function toCycloneDx(r: ScanResult): CycloneDxBom {
  const components = new Map<string, CdxComponent>();
  for (const p of r.packages) {
    const c = componentFor(p);
    if (!components.has(c["bom-ref"])) components.set(c["bom-ref"], c);
  }
  const vulnerabilities: CdxVulnerability[] = [];
  for (const f of r.findings) {
    if (f.kind !== "dependency" || !f.package) continue;
    const withPkg = f as Finding & { package: PackageRef };
    const c = componentFor(withPkg.package);
    if (!components.has(c["bom-ref"])) components.set(c["bom-ref"], c);
    vulnerabilities.push(vulnerabilityFor(withPkg));
  }
  vulnerabilities.sort((a, b) => cmp(a.id, b.id) || cmp(a["bom-ref"], b["bom-ref"]));
  const seenRefs = new Set<string>();
  for (const v of vulnerabilities) {
    let ref = v["bom-ref"];
    for (let n = 2; seenRefs.has(ref); n++) ref = `${v["bom-ref"]}-${n}`;
    v["bom-ref"] = ref;
    seenRefs.add(ref);
  }
  const rootName = basename(r.inputs.root.replace(/\\/g, "/").replace(/\/+$/, "")) || "project";
  return {
    $schema: CYCLONEDX_SCHEMA,
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    serialNumber: serialNumber(r),
    version: 1,
    metadata: {
      timestamp: r.finishedAt,
      tools: {
        components: [
          {
            type: "application",
            name: TOOL_DISPLAY_NAME,
            version: r.tool.version,
            externalReferences: [{ type: "website", url: TOOL_INFORMATION_URI }],
          },
        ],
      },
      component: { type: "application", "bom-ref": "root-component", name: rootName },
    },
    components: [...components.values()].sort((a, b) => cmp(a["bom-ref"], b["bom-ref"])),
    vulnerabilities,
  };
}
