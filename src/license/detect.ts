// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// Identifies a project's own license from its LICENSE file text using a few
// distinctive phrases per license family. Returns an SPDX id or undefined.

import { normalizeLicense } from "./normalize.js";

function squashText(text: string): string {
  return text.toLowerCase().replace(/[^a-z0-9]+/g, " ").trim();
}

interface Signature {
  id: string;
  /** Every phrase must appear (after squashing). */
  all: string[];
  /** Phrases that must appear near the top, where the license title sits. */
  head?: string[];
}

const HEAD_CHARS = 600;

/** Ordered: more specific families first (AGPL and LGPL before GPL, BSD-3 before BSD-2). */
const SIGNATURES: Signature[] = [
  { id: "AGPL-3.0-only", all: [], head: ["gnu affero general public license", "version 3"] },
  { id: "LGPL-3.0-only", all: [], head: ["gnu lesser general public license", "version 3"] },
  { id: "LGPL-2.1-only", all: [], head: ["gnu lesser general public license", "version 2 1"] },
  { id: "LGPL-2.0-only", all: [], head: ["gnu library general public license", "version 2"] },
  { id: "GPL-3.0-only", all: [], head: ["gnu general public license", "version 3"] },
  { id: "GPL-2.0-only", all: [], head: ["gnu general public license", "version 2"] },
  { id: "MPL-2.0", all: ["mozilla public license", "2 0"] },
  { id: "Apache-2.0", all: ["apache license", "version 2 0"] },
  { id: "Unlicense", all: ["free and unencumbered software released into the public domain"] },
  { id: "ISC", all: ["permission to use copy modify and or distribute this software for any purpose with or without fee is hereby granted provided that the above copyright notice and this permission notice appear in all copies"] },
  { id: "0BSD", all: ["permission to use copy modify and or distribute this software for any purpose with or without fee"] },
  { id: "MIT", all: ["permission is hereby granted free of charge to any person obtaining a copy"] },
  { id: "BSD-3-Clause", all: ["redistribution and use in source and binary forms", "neither the name"] },
  { id: "BSD-3-Clause", all: ["redistribution and use in source and binary forms", "names of its contributors may"] },
  { id: "BSD-2-Clause", all: ["redistribution and use in source and binary forms"] },
];

/**
 * Detects the license in a LICENSE or COPYING file. An SPDX-License-Identifier
 * line wins; very short files that are just a license name are normalized.
 */
export function detectLicenseText(text: string): string | undefined {
  const tag = /SPDX-License-Identifier:\s*([^\n*]+?)\s*(?:\*\/)?\s*$/m.exec(text);
  if (tag) {
    const n = normalizeLicense(tag[1]!);
    if (n) return n;
  }
  const sq = squashText(text);
  if (sq === "") return undefined;
  const head = sq.slice(0, HEAD_CHARS);
  for (const s of SIGNATURES) {
    if (s.all.every((p) => sq.includes(p)) && (s.head ?? []).every((p) => head.includes(p))) return s.id;
  }
  if (text.trim().length <= 80) {
    const first = text.trim().split(/\r?\n/)[0] ?? "";
    return normalizeLicense(first.replace(/\blicen[cs]e\b/i, "").trim() || first);
  }
  return undefined;
}

const PERMISSIVE = new Set(["MIT", "MIT-0", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "0BSD", "ISC", "Unlicense", "Zlib", "BSL-1.0", "CC0-1.0", "BlueOak-1.0.0", "UPL-1.0", "PSF-2.0", "X11"]);

export function isPermissive(id: string): boolean {
  return PERMISSIVE.has(id);
}

/** GPL and AGPL family ids, any version. LGPL is weak copyleft and excluded. */
export function isStrongCopyleft(id: string): boolean {
  return /^(A?GPL)-\d/.test(id);
}
