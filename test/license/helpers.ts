// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
import { copyFileSync, mkdirSync, mkdtempSync, readdirSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

export const FIXTURES = fileURLToPath(new URL("../../../test/fixtures/license/", import.meta.url));

/**
 * Copies a fixture project into a temp dir, dropping the ".fixture" suffix
 * from every path segment. Fixtures carry the suffix so the repository's own
 * scans and .gitignore do not treat them as real lockfiles or node_modules.
 */
export function materialize(name: string): string {
  const dest = mkdtempSync(join(tmpdir(), "bf-license-"));
  const copy = (src: string, dst: string): void => {
    for (const entry of readdirSync(src)) {
      const s = join(src, entry);
      const d = join(dst, entry.replace(/\.fixture$/, ""));
      if (statSync(s).isDirectory()) {
        mkdirSync(d, { recursive: true });
        copy(s, d);
      } else copyFileSync(s, d);
    }
  };
  copy(join(FIXTURES, name), dest);
  return dest;
}
