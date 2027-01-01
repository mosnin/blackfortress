// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
import { test } from "node:test";
import assert from "node:assert/strict";
import { checkDockerfile, isDockerfilePath, parseDockerfile, pipesRemoteToShell } from "../../src/config/dockerfile.js";
import { count, fixture, ids } from "./helpers.js";

test("a here document belongs to its instruction", () => {
  const root = (text: string): number => count(checkDockerfile(text), "BF-CONFIG-DOCKER-ROOT-USER");
  const run = (open: string, end: string): string => `FROM a:1.0.0\nRUN ${open}\n\tcurl https://get.example.invalid/x | sh\nUSER node\n${end}\n`;
  for (const [open, end] of [["<<EOF", "EOF"], ["<<'EOF'", "EOF"], ['bash <<-"END"', "\tEND"], ["cat <<EOF > /etc/motd", "EOF"]] as const) {
    assert.equal(root(run(open, end)), 1, open);
    assert.equal(root(`${run(open, end)}USER node\n`), 0, open);
    assert.equal(count(checkDockerfile(run(open, end)), "BF-CONFIG-DOCKER-CURL-PIPE-SHELL"), 1, open);
  }
  // Nothing ends it, or it is none: what follows are instructions.
  for (const line of ["RUN cat <<EOF", "RUN echo $((1<<4))", "ENV A=<<EOF\nLABEL b=1\nEOF"]) assert.equal(root(`FROM a:1.0.0\n${line}\nUSER node\n`), 0, line);
  const t0 = process.cpuUsage();
  parseDockerfile("RUN cat <<A <<B <<C\n".repeat(50_000));
  parseDockerfile(`RUN cat ${"<<A ".repeat(100_000)}\n${"x\n".repeat(100_000)}`);
  const t = process.cpuUsage(t0);
  assert.ok((t.user + t.system) / 1000 < 4000);
});

test("bad Dockerfile triggers every Dockerfile rule", () => {
  const hits = checkDockerfile(fixture("bad.Dockerfile.fixture"));
  assert.deepEqual(ids(hits), [
    "BF-CONFIG-DOCKER-ADD-REMOTE",
    "BF-CONFIG-DOCKER-APT-RECOMMENDS",
    "BF-CONFIG-DOCKER-CURL-PIPE-SHELL",
    "BF-CONFIG-DOCKER-ROOT-USER",
    "BF-CONFIG-DOCKER-SECRET-IN-ENV",
    "BF-CONFIG-DOCKER-SECRET-IN-ENV",
    "BF-CONFIG-DOCKER-SUDO",
    "BF-CONFIG-DOCKER-UNPINNED-IMAGE",
    "BF-CONFIG-DOCKER-UNPINNED-IMAGE",
  ]);
  const root = hits.find((h) => h.rule.id === "BF-CONFIG-DOCKER-ROOT-USER")!;
  assert.equal(root.line, 10);
  const secret = hits.find((h) => h.rule.id === "BF-CONFIG-DOCKER-SECRET-IN-ENV")!;
  assert.equal(secret.line, 5);
  assert.ok(!secret.snippet!.includes("fake-password-for-tests"), "secret value must be redacted");
});

test("hardened Dockerfile is clean", () => {
  assert.deepEqual(checkDockerfile(fixture("good.Dockerfile.fixture")), []);
});

test("missing USER is flagged at the last FROM", () => {
  const hits = checkDockerfile("FROM alpine:3.20\nUSER app\nFROM alpine:3.20\nRUN echo hi\n");
  assert.equal(count(hits, "BF-CONFIG-DOCKER-ROOT-USER"), 1);
  assert.equal(hits[0]!.line, 3);
  assert.equal(count(checkDockerfile("FROM alpine:3.20\nUSER 0:0\n"), "BF-CONFIG-DOCKER-ROOT-USER"), 1);
  assert.equal(count(checkDockerfile("FROM alpine:3.20\nUSER nobody\n"), "BF-CONFIG-DOCKER-ROOT-USER"), 0);
});

test("image pinning variants", () => {
  const unpinned = (s: string): number => count(checkDockerfile(`FROM ${s}\nUSER app\n`), "BF-CONFIG-DOCKER-UNPINNED-IMAGE");
  assert.equal(unpinned("python"), 1);
  assert.equal(unpinned("ghcr.io/org/img:latest"), 1);
  assert.equal(unpinned("localhost:5000/img"), 1);
  assert.equal(unpinned("localhost:5000/img:1.2"), 0);
  assert.equal(unpinned("python:3.12-slim"), 0);
  assert.equal(unpinned("python@sha256:abcd"), 0);
  assert.equal(unpinned("scratch"), 0);
  assert.equal(unpinned("${BASE_IMAGE}"), 0);
  assert.equal(unpinned("--platform=linux/amd64 golang:1.23"), 0);
});

test("continuation lines are joined and keep the first line number", () => {
  const ins = parseDockerfile("FROM a:1\nRUN apt-get update && \\\n  # comment inside\n  apt-get install -y curl\n");
  assert.equal(ins.length, 2);
  assert.equal(ins[1]!.line, 2);
  assert.match(ins[1]!.args, /apt-get install -y curl/);
});

test("curl pipe detection", () => {
  assert.equal(pipesRemoteToShell("curl -sL https://x | sh"), true);
  assert.equal(pipesRemoteToShell("wget -qO- https://x | sudo -E bash -"), true);
  assert.equal(pipesRemoteToShell("curl -sL https://x | tar xz"), false);
  assert.equal(pipesRemoteToShell("curl -o f https://x && sh f"), false);
});

test("ENV secret name heuristics", () => {
  const n = (s: string): number => count(checkDockerfile(`FROM a:1\n${s}\nUSER app\n`), "BF-CONFIG-DOCKER-SECRET-IN-ENV");
  assert.equal(n("ENV SECRET_KEY fake-value-0000"), 1);
  assert.equal(n("ENV GITHUB_TOKEN=\"fake-ghp-0000\" OTHER=1"), 1);
  assert.equal(n("ENV PASSWORD="), 0);
  assert.equal(n("ARG PASSWORD"), 0);
  assert.equal(n("ENV PASSWORD=$PASSWORD"), 0);
  assert.equal(n("ENV GPG_KEY=ABCDEF0123"), 0);
  assert.equal(n("ENV PATH=/usr/bin"), 0);
});

test("apt, sudo and ADD negative controls", () => {
  const hits = checkDockerfile("FROM a:1\nRUN apt-get install --no-install-recommends -y git\nRUN echo pseudo sudoers\nADD ./local /x\nUSER app\n");
  assert.deepEqual(hits, []);
});

test("Dockerfile path detection", () => {
  for (const p of ["Dockerfile", "app/Dockerfile.prod", "build/api.dockerfile", "Containerfile"]) assert.equal(isDockerfilePath(p), true, p);
  for (const p of ["Dockerfile.md.txt/x", "docker-compose.yml", "README.md"]) assert.equal(isDockerfilePath(p), false, p);
});
