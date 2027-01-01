#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// Entry point for the GitHub Action (action.yml) and the routine workflow.
// Runs one scan (or one routine run) from this checkout's built dist/, writes
// the JSON result, the SARIF log and the requested report, and sets the step
// outputs. It always exits 0 when the scan itself completed, so the SARIF can
// be uploaded first; the action's last step enforces the verdict.
//
// Inputs come from environment variables, never from interpolated text:
//   BF_PATH, BF_FAIL_ON, BF_FORMAT, BF_OFFLINE, BF_OUTPUT_DIR, BF_MODE (scan | routine)

import { appendFileSync, mkdirSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const dist = join(here, "..", "dist");
const lib = await import(join(dist, "index.js"));
const report = await import(join(dist, "report", "index.js"));

const env = process.env;
const root = resolve(env.BF_PATH || ".");
const mode = env.BF_MODE || "scan";
const failOn = env.BF_FAIL_ON || undefined;
const format = env.BF_FORMAT || "markdown";
const offline = /^(1|true|yes)$/i.test(env.BF_OFFLINE || "");
const outDir = resolve(env.BF_OUTPUT_DIR || join(env.RUNNER_TEMP || ".", "blackfortress"));
const SEVERITIES = ["critical", "high", "medium", "low", "info"];
const FORMATS = ["json", "sarif", "markdown", "cyclonedx", "agent"];

function setOutput(name, value) {
  if (env.GITHUB_OUTPUT) appendFileSync(env.GITHUB_OUTPUT, `${name}=${String(value).replace(/[\r\n]/g, " ")}\n`);
}

function fail(message, code = 2) {
  console.error(`blackfortress: ${message}`);
  setOutput("verdict", "error");
  process.exit(code);
}

if (failOn !== undefined && !SEVERITIES.includes(failOn)) fail(`fail-on must be one of ${SEVERITIES.join(", ")}`);
if (!FORMATS.includes(format)) fail(`format must be one of ${FORMATS.join(", ")}`);
if (mode !== "scan" && mode !== "routine") fail("BF_MODE must be scan or routine");

const scanOptions = { offline };
if (failOn) scanOptions.failOn = failOn;

let result;
let routine;
try {
  if (mode === "routine") {
    const harness = await import(join(dist, "harness", "index.js"));
    routine = await harness.runRoutine({ root, scanOptions, log: (m) => console.error(`blackfortress: ${m}`) });
    result = routine.scan;
  } else {
    result = await lib.runScan(root, scanOptions, { log: (m) => console.error(`blackfortress: ${m}`) });
  }
} catch (e) {
  fail(`${e && e.code ? e.code + ": " : ""}${e instanceof Error ? e.message : String(e)}`);
}

mkdirSync(outDir, { recursive: true });
const jsonPath = join(outDir, "blackfortress.json");
const sarifPath = join(outDir, "blackfortress.sarif");
writeFileSync(jsonPath, JSON.stringify(result, null, 2) + "\n");
writeFileSync(sarifPath, JSON.stringify(report.toSarif(result), null, 2) + "\n");
const renderers = {
  json: () => JSON.stringify(result, null, 2),
  sarif: () => JSON.stringify(report.toSarif(result), null, 2),
  markdown: () => report.toMarkdown(result),
  cyclonedx: () => JSON.stringify(report.toCycloneDx(result), null, 2),
  agent: () => JSON.stringify(report.toJsonForAgents(result), null, 2),
};
const ext = { json: "json", sarif: "sarif", markdown: "md", cyclonedx: "cdx.json", agent: "agent.json" }[format];
const reportPath = join(outDir, `report.${ext}`);
writeFileSync(reportPath, renderers[format]() + "\n");

if (env.GITHUB_STEP_SUMMARY) {
  const md = routine ? `${report.toMarkdown(result)}\n\n---\n\nRoutine: ${routine.added.length} new, ${routine.fixed.length} fixed, ${routine.noLongerReported.length} no longer reported, ${routine.regressed.length} regressed, ${routine.newAdvisories.length} newly published advisories.\n` : report.toMarkdown(result);
  appendFileSync(env.GITHUB_STEP_SUMMARY, md + "\n");
}

setOutput("verdict", result.verdict);
setOutput("sarif", sarifPath);
setOutput("json", jsonPath);
setOutput("report", reportPath);
setOutput("result-sha256", result.resultSha256);
if (routine) setOutput("history-entry", routine.entryPath);
const s = result.summary;
console.log(`blackfortress: ${result.verdict} (failOn ${result.failOn}; ${s.active} active, ${s.suppressed} suppressed; resultSha256 ${result.resultSha256})`);
