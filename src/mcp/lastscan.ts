// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// The most recent scan of a repository, kept at <root>/.blackfortress/last-scan.json
// so that later commands (explain, fix-plan, the MCP list and get tools) can
// answer without scanning again.

import { existsSync, readFileSync } from "node:fs";
import { assertNoSymlinkBelow, writeFileNoFollow } from "../safefs.js";
import { join } from "node:path";
import { SCHEMA_VERSION, type ScanResult } from "../model.js";

export const STATE_DIR = ".blackfortress";
export const LAST_SCAN_FILE = "last-scan.json";
/** Refuse to parse scan files larger than this. */
export const MAX_SCAN_FILE_BYTES = 256 * 1024 * 1024;

export class ScanFileError extends Error {}

export function lastScanPath(root: string): string {
  return join(root, STATE_DIR, LAST_SCAN_FILE);
}

/**
 * Writes the result atomically (random exclusive temp file, then rename).
 * Refuses when `<root>/.blackfortress` or the file is a symlink, so a
 * repository cannot redirect the write outside itself.
 */
export function saveLastScan(root: string, result: ScanResult): string {
  const file = lastScanPath(root);
  writeFileNoFollow(file, JSON.stringify(result, null, 2) + "\n", { root });
  return file;
}

/** Checks the fields every consumer relies on. Throws ScanFileError otherwise. */
export function parseScanResult(text: string, label: string): ScanResult {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch (e) {
    throw new ScanFileError(`${label} is not valid JSON: ${(e as Error).message}`);
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) throw new ScanFileError(`${label} is not a scan result`);
  const o = parsed as Record<string, unknown>;
  if (o["schema"] !== SCHEMA_VERSION) throw new ScanFileError(`${label} is not a ${SCHEMA_VERSION} document`);
  if (!Array.isArray(o["findings"]) || !Array.isArray(o["coverage"])) throw new ScanFileError(`${label} has no findings or coverage list`);
  const inputs = o["inputs"];
  if (!inputs || typeof inputs !== "object") throw new ScanFileError(`${label} has no inputs section`);
  for (const f of o["findings"] as unknown[]) {
    if (!f || typeof f !== "object") throw new ScanFileError(`${label} has a malformed finding`);
    const r = f as Record<string, unknown>;
    if (typeof r["fingerprint"] !== "string" || typeof r["ruleId"] !== "string" || typeof r["severity"] !== "string") {
      throw new ScanFileError(`${label} has a malformed finding`);
    }
  }
  if (!Array.isArray(o["packages"])) o["packages"] = [];
  return parsed as ScanResult;
}

export function readScanFile(file: string): ScanResult {
  let text: string;
  try {
    text = readFileSync(file, "utf8");
  } catch (e) {
    const code = (e as NodeJS.ErrnoException).code;
    throw new ScanFileError(code === "ENOENT" ? `${file} does not exist` : `cannot read ${file}: ${(e as Error).message}`);
  }
  if (text.length > MAX_SCAN_FILE_BYTES) throw new ScanFileError(`${file} is too large`);
  return parseScanResult(text, file);
}

/** The last scan of `root`, or null when none was saved. */
export function loadLastScan(root: string): ScanResult | null {
  const file = lastScanPath(root);
  if (!existsSync(file)) return null;
  try {
    assertNoSymlinkBelow(root, file);
  } catch (e) {
    throw new ScanFileError((e as Error).message);
  }
  return readScanFile(file);
}
