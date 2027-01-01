// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import type { SourceFile } from "../../src/model.js";

/** test/fixtures/sca, resolved from the compiled test location dist-test/test/sca. */
export const FIXTURES = fileURLToPath(new URL("../../../test/fixtures/sca/", import.meta.url));

/** Loads every file under a fixture directory as SourceFiles with paths relative to `base`. */
export function loadFixtureFiles(dir: string, base = FIXTURES): SourceFile[] {
  const out: SourceFile[] = [];
  const walk = (abs: string): void => {
    for (const name of readdirSync(abs).sort()) {
      const p = join(abs, name);
      if (statSync(p).isDirectory()) walk(p);
      else {
        const rel = p.slice(base.length).split("\\").join("/").replace(/^\/+/, "");
        out.push({ path: rel, absPath: p, size: statSync(p).size, read: () => readFileSync(p, "utf8") });
      }
    }
  };
  walk(join(base, dir));
  return out;
}

export function memFile(path: string, content: string): SourceFile {
  return { path, absPath: "/mem/" + path, size: content.length, read: () => content };
}
