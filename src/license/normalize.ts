// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// Turns the free-form license strings found in package metadata into SPDX
// expressions. The alias table below is BlackFortress's own list of common
// spellings; unknown strings return undefined rather than a guess.

import { formatSpdx, parseSpdx } from "./spdx.js";
import type { SpdxNode } from "./spdx.js";

/** Common SPDX ids, used to restore canonical casing ("mit" -> "MIT"). */
const KNOWN_IDS = [
  "0BSD", "AFL-3.0", "AGPL-1.0-only", "AGPL-1.0-or-later", "AGPL-3.0", "AGPL-3.0-only", "AGPL-3.0-or-later", "Apache-1.1", "Apache-2.0",
  "APSL-2.0", "Artistic-1.0", "Artistic-2.0", "BlueOak-1.0.0", "BSD-1-Clause", "BSD-2-Clause", "BSD-2-Clause-Patent", "BSD-3-Clause",
  "BSD-3-Clause-Clear", "BSD-4-Clause", "BSL-1.0", "BUSL-1.1", "CAL-1.0", "CC-BY-3.0", "CC-BY-4.0", "CC-BY-NC-4.0", "CC-BY-NC-ND-4.0",
  "CC-BY-NC-SA-4.0", "CC-BY-SA-3.0", "CC-BY-SA-4.0", "CC0-1.0", "CDDL-1.0", "CDDL-1.1", "CECILL-2.1", "CPL-1.0", "ECL-2.0", "EPL-1.0",
  "EPL-2.0", "EUPL-1.1", "EUPL-1.2", "GFDL-1.3-only", "GFDL-1.3-or-later", "GPL-1.0-only", "GPL-1.0-or-later", "GPL-2.0", "GPL-2.0-only",
  "GPL-2.0-or-later", "GPL-3.0", "GPL-3.0-only", "GPL-3.0-or-later", "HPND", "ISC", "LGPL-2.0-only", "LGPL-2.0-or-later", "LGPL-2.1",
  "LGPL-2.1-only", "LGPL-2.1-or-later", "LGPL-3.0", "LGPL-3.0-only", "LGPL-3.0-or-later", "MIT", "MIT-0", "MPL-1.1", "MPL-2.0",
  "MPL-2.0-no-copyleft-exception", "MS-PL", "MS-RL", "MulanPSL-2.0", "NCSA", "ODbL-1.0", "OFL-1.1", "OpenSSL", "OSL-3.0", "PostgreSQL",
  "PSF-2.0", "Python-2.0", "Ruby", "SSPL-1.0", "Unicode-3.0", "Unicode-DFS-2016", "Unlicense", "UPL-1.0", "Vim", "W3C", "WTFPL",
  "X11", "Zlib", "ZPL-2.1", "Commons-Clause", "Elastic-2.0", "Classpath-exception-2.0", "LLVM-exception", "GCC-exception-3.1",
];

const CANONICAL = new Map(KNOWN_IDS.map((id) => [id.toLowerCase(), id]));

/** Deprecated ids rewritten to their current form. */
const DEPRECATED: Record<string, string> = {
  "gpl-2.0": "GPL-2.0-only",
  "gpl-3.0": "GPL-3.0-only",
  "lgpl-2.1": "LGPL-2.1-only",
  "lgpl-3.0": "LGPL-3.0-only",
  "agpl-3.0": "AGPL-3.0-only",
  "gpl-2.0+": "GPL-2.0-or-later",
  "gpl-3.0+": "GPL-3.0-or-later",
  "lgpl-2.1+": "LGPL-2.1-or-later",
  "lgpl-3.0+": "LGPL-3.0-or-later",
  "agpl-3.0+": "AGPL-3.0-or-later",
};

/** Free-form spellings, keyed by a squashed lower-case form (see squash()). */
const ALIASES: Record<string, string> = {
  mit: "MIT",
  mitlicense: "MIT",
  themitlicense: "MIT",
  mitx11: "MIT",
  expat: "MIT",
  isc: "ISC",
  isclicense: "ISC",
  iscl: "ISC",
  apache: "Apache-2.0",
  apache2: "Apache-2.0",
  apache20: "Apache-2.0",
  apachev2: "Apache-2.0",
  apachelicense: "Apache-2.0",
  apachelicense2: "Apache-2.0",
  apachelicense20: "Apache-2.0",
  apachelicenseversion20: "Apache-2.0",
  apachesoftwarelicense: "Apache-2.0",
  apachesoftwarelicense20: "Apache-2.0",
  asl20: "Apache-2.0",
  asl2: "Apache-2.0",
  bsd: "BSD-3-Clause",
  bsdlicense: "BSD-3-Clause",
  newbsd: "BSD-3-Clause",
  newbsdlicense: "BSD-3-Clause",
  modifiedbsd: "BSD-3-Clause",
  bsd3: "BSD-3-Clause",
  bsd3clause: "BSD-3-Clause",
  "3clausebsd": "BSD-3-Clause",
  bsd2: "BSD-2-Clause",
  bsd2clause: "BSD-2-Clause",
  simplifiedbsd: "BSD-2-Clause",
  freebsd: "BSD-2-Clause",
  "2clausebsd": "BSD-2-Clause",
  gpl: "GPL-2.0-or-later",
  gnugpl: "GPL-2.0-or-later",
  gnugeneralpubliclicense: "GPL-2.0-or-later",
  gplv2: "GPL-2.0-only",
  gpl2: "GPL-2.0-only",
  gplv2plus: "GPL-2.0-or-later",
  gplv3: "GPL-3.0-only",
  gpl3: "GPL-3.0-only",
  gplv3plus: "GPL-3.0-or-later",
  gnugplv2: "GPL-2.0-only",
  gnugplv3: "GPL-3.0-only",
  gnugeneralpubliclicensev2: "GPL-2.0-only",
  gnugeneralpubliclicensev3: "GPL-3.0-only",
  gnugeneralpubliclicensev2plus: "GPL-2.0-or-later",
  gnugeneralpubliclicensev3plus: "GPL-3.0-or-later",
  lgpl: "LGPL-2.0-or-later",
  lgplv2: "LGPL-2.0-only",
  lgplv21: "LGPL-2.1-only",
  lgplv2plus: "LGPL-2.0-or-later",
  lgplv3: "LGPL-3.0-only",
  lgplv3plus: "LGPL-3.0-or-later",
  gnulgpl: "LGPL-2.0-or-later",
  gnulessergeneralpubliclicensev2: "LGPL-2.0-only",
  gnulessergeneralpubliclicensev3: "LGPL-3.0-only",
  gnulessergeneralpubliclicensev2plus: "LGPL-2.0-or-later",
  gnulessergeneralpubliclicensev3plus: "LGPL-3.0-or-later",
  gnulibraryorlessergeneralpubliclicense: "LGPL-2.0-or-later",
  agpl: "AGPL-3.0-only",
  agplv3: "AGPL-3.0-only",
  agpl3: "AGPL-3.0-only",
  agplv3plus: "AGPL-3.0-or-later",
  gnuaffero: "AGPL-3.0-only",
  gnuafferogeneralpubliclicensev3: "AGPL-3.0-only",
  gnuafferogeneralpubliclicensev3plus: "AGPL-3.0-or-later",
  mpl: "MPL-2.0",
  mpl2: "MPL-2.0",
  mpl20: "MPL-2.0",
  mozillapubliclicense20: "MPL-2.0",
  mozillapubliclicense20mpl20: "MPL-2.0",
  mpl11: "MPL-1.1",
  epl: "EPL-2.0",
  epl1: "EPL-1.0",
  epl10: "EPL-1.0",
  epl2: "EPL-2.0",
  epl20: "EPL-2.0",
  eclipsepubliclicense20: "EPL-2.0",
  eclipsepubliclicense10: "EPL-1.0",
  unlicense: "Unlicense",
  theunlicense: "Unlicense",
  cc0: "CC0-1.0",
  cc010: "CC0-1.0",
  cc0v1: "CC0-1.0",
  publicdomain: "LicenseRef-Public-Domain",
  wtfpl: "WTFPL",
  zlib: "Zlib",
  zliblibpng: "Zlib",
  boost: "BSL-1.0",
  boostsoftwarelicense: "BSL-1.0",
  boostsoftwarelicense10: "BSL-1.0",
  psf: "PSF-2.0",
  psfl: "PSF-2.0",
  psf2: "PSF-2.0",
  pythonsoftwarefoundationlicense: "PSF-2.0",
  artistic: "Artistic-2.0",
  artistic2: "Artistic-2.0",
  artisticlicense: "Artistic-2.0",
  artisticlicense20: "Artistic-2.0",
  blueoak: "BlueOak-1.0.0",
  blueoak100: "BlueOak-1.0.0",
  cddl: "CDDL-1.0",
  ruby: "Ruby",
  rubylicense: "Ruby",
  sspl: "SSPL-1.0",
  serversidepubliclicense: "SSPL-1.0",
  bsl11: "BUSL-1.1",
  busl: "BUSL-1.1",
  businesssourcelicense11: "BUSL-1.1",
  eupl12: "EUPL-1.2",
  unlicensed: "LicenseRef-UNLICENSED",
  proprietary: "LicenseRef-Proprietary",
  commercial: "LicenseRef-Proprietary",
};

/** Lower-cases, folds "+" and "or later" to "plus", "version" to "v", and drops everything but letters and digits. */
function squash(s: string): string {
  return s
    .toLowerCase()
    .replace(/\bor[\s-]+(any[\s-]+)?later(\s+version)?/g, " plus ")
    .replace(/\+/g, " plus ")
    .replace(/\bversion\b/g, " v ")
    .replace(/licence/g, "license")
    .replace(/[^a-z0-9]/g, "");
}

function aliasLookup(s: string): string | undefined {
  const k = squash(s);
  if (ALIASES[k]) return ALIASES[k];
  const noV = k.replace(/v(\d)/g, "$1");
  if (ALIASES[noV]) return ALIASES[noV];
  const withV = k.replace(/([a-z])(\d)/, "$1v$2");
  if (ALIASES[withV]) return ALIASES[withV];
  for (const cand of [k, noV]) {
    const noLicense = cand.replace(/license(?=v?\d|plus|$)/, "");
    if (noLicense !== cand && ALIASES[noLicense]) return ALIASES[noLicense];
  }
  return undefined;
}

function canonicalId(id: string): string {
  const lower = id.toLowerCase();
  const dep = DEPRECATED[lower];
  if (dep) return dep;
  if (lower.startsWith("licenseref-") || lower.startsWith("documentref-")) return id;
  return CANONICAL.get(lower) ?? id;
}

function canonicalizeTree(n: SpdxNode): SpdxNode {
  if (n.type !== "license") return { type: n.type, left: canonicalizeTree(n.left), right: canonicalizeTree(n.right) };
  const withPlus = DEPRECATED[`${n.id.toLowerCase()}${n.plus ? "+" : ""}`];
  const base: SpdxNode = withPlus
    ? { type: "license", id: withPlus, plus: false }
    : { type: "license", id: canonicalId(n.id), plus: n.plus };
  if (n.exception) base.exception = CANONICAL.get(n.exception.toLowerCase()) ?? n.exception;
  return base;
}

function isKnownTree(n: SpdxNode): boolean {
  if (n.type !== "license") return isKnownTree(n.left) && isKnownTree(n.right);
  const lower = n.id.toLowerCase();
  return CANONICAL.has(lower) || lower in DEPRECATED || lower.startsWith("licenseref-") || lower.startsWith("documentref-");
}

function tryParse(s: string): SpdxNode | undefined {
  try {
    return parseSpdx(s);
  } catch {
    return undefined;
  }
}

/**
 * Normalizes a license string to an SPDX expression, or undefined when it
 * cannot be interpreted. Accepts SPDX expressions in any case, common
 * free-form names, and "A / B", "A or B", "A, B" style dual licensing.
 */
export function normalizeLicense(raw: string | undefined | null): string | undefined {
  if (raw === undefined || raw === null) return undefined;
  let s = String(raw).trim().replace(/^\(([^()]*)\)$/, "$1").trim();
  if (s === "" || /^(unknown|none|n\/a|other|see license|see license file|license\.txt)$/i.test(s)) return undefined;
  if (/^see license in\b/i.test(s) || /^file\b/i.test(s) || s.length > 200) return undefined;
  s = s.replace(/^the\s+/i, "");
  const alias = aliasLookup(s);
  if (alias) return alias;
  const tree = tryParse(s);
  if (tree) {
    const fixed = rewriteUnknownLeaves(tree);
    if (fixed) return formatSpdx(canonicalizeTree(fixed));
  }
  const parts = s.split(/\s*(?:\/|\bor\b|\bOR\b|,|;|\|)\s*/).filter(Boolean);
  if (parts.length > 1) {
    const each = parts.map((p) => normalizeLicense(p));
    if (each.every((x): x is string => !!x)) return each.map((x) => (/\s/.test(x) ? `(${x})` : x)).join(" OR ");
  }
  const andParts = s.split(/\s+(?:and|AND|&)\s+/).filter(Boolean);
  if (andParts.length > 1) {
    const each = andParts.map((p) => normalizeLicense(p));
    if (each.every((x): x is string => !!x)) return each.map((x) => (/\s/.test(x) ? `(${x})` : x)).join(" AND ");
  }
  return undefined;
}

/** Replaces unknown leaves in a parsed tree with their alias, or returns undefined if any stays unknown. */
function rewriteUnknownLeaves(n: SpdxNode): SpdxNode | undefined {
  if (n.type !== "license") {
    const l = rewriteUnknownLeaves(n.left);
    const r = rewriteUnknownLeaves(n.right);
    return l && r ? { type: n.type, left: l, right: r } : undefined;
  }
  if (isKnownTree(n)) return n;
  const a = aliasLookup(n.id + (n.plus ? "+" : ""));
  if (!a) return /[-.]\d/.test(n.id) ? n : undefined;
  const t = tryParse(a);
  if (!t) return undefined;
  if (t.type === "license" && n.exception) t.exception = n.exception;
  return t;
}

/** Converts npm's legacy forms: {type: "MIT"} and [{type: "MIT"}, {type: "Apache-2.0"}]. */
export function npmLicenseField(license: unknown, licenses?: unknown): string | undefined {
  const one = (v: unknown): string | undefined => {
    if (typeof v === "string") return normalizeLicense(v);
    if (v && typeof v === "object" && typeof (v as { type?: unknown }).type === "string") return normalizeLicense((v as { type: string }).type);
    return undefined;
  };
  const direct = one(license);
  if (direct) return direct;
  const list = Array.isArray(license) ? license : Array.isArray(licenses) ? licenses : undefined;
  if (list && list.length > 0) {
    const each = list.map(one);
    if (each.every((x): x is string => !!x)) return [...new Set(each)].map((x) => (/\s/.test(x) ? `(${x})` : x)).join(" OR ");
  }
  return undefined;
}

/** Maps a Python trove classifier ("License :: OSI Approved :: MIT License") to SPDX. */
export function classifierToSpdx(classifier: string): string | undefined {
  const parts = classifier.split("::").map((p) => p.trim());
  if (parts[0] !== "License") return undefined;
  const last = parts[parts.length - 1] ?? "";
  if (/^(OSI Approved|Other\/Proprietary License|Freely Distributable|Freeware)$/i.test(last)) {
    return /Proprietary/i.test(last) ? "LicenseRef-Proprietary" : undefined;
  }
  const m = /\((.*)\)\s*$/.exec(last);
  if (m) {
    const inner = normalizeLicense(m[1]!);
    if (inner) return inner;
  }
  return normalizeLicense(last.replace(/\s*\(.*\)\s*$/, ""));
}
