// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// The names of files that declare dependencies. Discovery uses them to keep a
// manifest it leaves out from going unnoticed, the sca scanner to read them.

const NAMES: ReadonlySet<string> = new Set([
  "package.json",
  "pyproject.toml",
  "Pipfile",
  "Cargo.toml",
  "Gemfile",
  "gems.rb",
  "composer.json",
  "pom.xml",
  "build.gradle",
  "build.gradle.kts",
  "Directory.Packages.props",
  "Directory.Build.props",
  "Directory.Build.targets",
  "packages.config",
]);

/** True for files that declare the dependencies of a project. */
export function isManifestName(name: string): boolean {
  return NAMES.has(name) || /\.(?:cs|fs|vb)proj$/i.test(name);
}
