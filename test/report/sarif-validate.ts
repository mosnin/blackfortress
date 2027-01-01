// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// A structural validator for the SARIF 2.1.0 properties BlackFortress emits
// and GitHub code scanning requires. Returns a list of problems.

type Obj = Record<string, unknown>;

function isObj(v: unknown): v is Obj {
  return !!v && typeof v === "object" && !Array.isArray(v);
}

const LEVELS = new Set(["none", "note", "warning", "error"]);

export function validateSarif(doc: unknown): string[] {
  const errs: string[] = [];
  if (!isObj(doc)) return ["root is not an object"];
  if (doc.version !== "2.1.0") errs.push("version must be 2.1.0");
  if (typeof doc.$schema !== "string" || !doc.$schema.includes("sarif")) errs.push("$schema missing");
  if (!Array.isArray(doc.runs) || doc.runs.length === 0) return [...errs, "runs must be a non-empty array"];
  doc.runs.forEach((run: unknown, ri: number) => {
    const at = `runs[${ri}]`;
    if (!isObj(run)) return errs.push(`${at} not an object`);
    const tool = run.tool;
    if (!isObj(tool) || !isObj(tool.driver)) return errs.push(`${at}.tool.driver missing`);
    const driver = tool.driver;
    if (typeof driver.name !== "string" || !driver.name) errs.push(`${at}.tool.driver.name missing`);
    const rules = Array.isArray(driver.rules) ? driver.rules : [];
    const ids = new Set<string>();
    rules.forEach((rule: unknown, i: number) => {
      if (!isObj(rule) || typeof rule.id !== "string" || !rule.id) return errs.push(`${at} rule ${i} has no id`);
      if (ids.has(rule.id)) errs.push(`${at} duplicate rule id ${rule.id}`);
      ids.add(rule.id);
      for (const k of ["shortDescription", "fullDescription", "help"]) {
        const v = rule[k];
        if (v !== undefined && (!isObj(v) || typeof v.text !== "string")) errs.push(`${at} rule ${rule.id}.${k}.text missing`);
      }
      const props = rule.properties;
      if (isObj(props) && props["security-severity"] !== undefined) {
        const s = props["security-severity"];
        if (typeof s !== "string" || !/^\d+(\.\d+)?$/.test(s) || Number(s) < 0 || Number(s) > 10) errs.push(`${at} rule ${rule.id} security-severity invalid`);
      }
    });
    if (!Array.isArray(run.results)) return errs.push(`${at}.results missing`);
    run.results.forEach((res: unknown, i: number) => {
      const rat = `${at}.results[${i}]`;
      if (!isObj(res)) return errs.push(`${rat} not an object`);
      if (!isObj(res.message) || typeof res.message.text !== "string" || !res.message.text) errs.push(`${rat}.message.text missing`);
      if (typeof res.ruleId !== "string" || !ids.has(res.ruleId)) errs.push(`${rat}.ruleId not in rules`);
      if (typeof res.ruleIndex === "number" && (rules[res.ruleIndex] as Obj | undefined)?.id !== res.ruleId) errs.push(`${rat}.ruleIndex mismatch`);
      if (res.level !== undefined && !LEVELS.has(String(res.level))) errs.push(`${rat}.level invalid`);
      if (!Array.isArray(res.locations) || res.locations.length === 0) errs.push(`${rat}.locations empty`);
      for (const loc of Array.isArray(res.locations) ? res.locations : []) {
        const pl = isObj(loc) ? loc.physicalLocation : undefined;
        if (!isObj(pl) || !isObj(pl.artifactLocation)) {
          errs.push(`${rat} physicalLocation missing`);
          continue;
        }
        const uri = pl.artifactLocation.uri;
        if (typeof uri !== "string" || !uri) errs.push(`${rat} uri missing`);
        else {
          if (uri.startsWith("/") || /^[A-Za-z]:/.test(uri) || /^[a-z]+:\/\//i.test(uri) || uri.startsWith("file:")) errs.push(`${rat} uri ${uri} is absolute`);
          if (/\s|\\/.test(uri)) errs.push(`${rat} uri ${uri} has unencoded characters`);
        }
        if (pl.region !== undefined) {
          if (!isObj(pl.region)) errs.push(`${rat} region invalid`);
          else {
            const sl = pl.region.startLine;
            if (typeof sl !== "number" || !Number.isInteger(sl) || sl < 1) errs.push(`${rat} startLine must be >= 1`);
            const el = pl.region.endLine;
            if (el !== undefined && (typeof el !== "number" || el < (sl as number))) errs.push(`${rat} endLine before startLine`);
          }
        }
      }
      if (!isObj(res.partialFingerprints) || Object.keys(res.partialFingerprints).length === 0) errs.push(`${rat}.partialFingerprints missing`);
      if (res.suppressions !== undefined) {
        if (!Array.isArray(res.suppressions)) errs.push(`${rat}.suppressions not an array`);
        else for (const s of res.suppressions) if (!isObj(s) || (s.kind !== "external" && s.kind !== "inSource")) errs.push(`${rat} suppression kind invalid`);
      }
    });
  });
  return errs;
}
