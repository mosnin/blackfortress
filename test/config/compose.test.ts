// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
import { test } from "node:test";
import assert from "node:assert/strict";
import { checkCompose, isComposePath } from "../../src/config/compose.js";
import { fixture, ids } from "./helpers.js";

test("bad compose triggers every compose rule", () => {
  const hits = checkCompose(fixture("bad-compose.yml.fixture"));
  assert.deepEqual(ids(hits), [
    "BF-CONFIG-COMPOSE-DOCKER-SOCKET",
    "BF-CONFIG-COMPOSE-DOCKER-SOCKET",
    "BF-CONFIG-COMPOSE-HOST-NETWORK",
    "BF-CONFIG-COMPOSE-PRIVILEGED",
  ]);
  assert.equal(hits.find((h) => h.rule.id === "BF-CONFIG-COMPOSE-PRIVILEGED")!.line, 4);
  assert.equal(hits.find((h) => h.rule.id === "BF-CONFIG-COMPOSE-DOCKER-SOCKET")!.line, 7);
});

test("good compose is clean", () => {
  assert.deepEqual(checkCompose(fixture("good-compose.yml.fixture")), []);
});

test("compose path detection", () => {
  for (const p of ["docker-compose.yml", "compose.yaml", "deploy/docker-compose.prod.yml", "compose.override.yml"]) assert.equal(isComposePath(p), true, p);
  for (const p of ["composer.json", "k8s/deploy.yaml"]) assert.equal(isComposePath(p), false, p);
});
