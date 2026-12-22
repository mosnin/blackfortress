// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// Report writers: SARIF 2.1.0, CycloneDX 1.6, Markdown and compact agent JSON.

export { toSarif, sarifLevel, SARIF_SCHEMA, SARIF_FINGERPRINT_KEY } from "./sarif.js";
export type { SarifLog, SarifRule, SarifResult, SarifLevel } from "./sarif.js";
export { toCycloneDx, uuidFromHex, CYCLONEDX_SCHEMA } from "./cyclonedx.js";
export type { CycloneDxBom, CdxComponent, CdxVulnerability, CdxRating, CdxAnalysisState } from "./cyclonedx.js";
export { toMarkdown, escapeMarkdown } from "./markdown.js";
export type { MarkdownOptions } from "./markdown.js";
export { toJsonForAgents, UNTRUSTED_NOTE, AGENT_TEXT_LIMIT } from "./agent.js";
export type { AgentReport, AgentFinding } from "./agent.js";
export { purlFor, purlParts, formatPurl, encodePurlComponent, PURL_TYPE } from "./purl.js";
export { SEVERITY_SCORE } from "./util.js";
