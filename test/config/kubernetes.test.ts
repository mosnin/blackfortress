// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
import { test } from "node:test";
import assert from "node:assert/strict";
import { checkKubernetes } from "../../src/config/kubernetes.js";
import { count, fixture, ids } from "./helpers.js";

test("bad manifests trigger the Kubernetes rules", () => {
  const hits = checkKubernetes(fixture("bad-k8s.yaml.fixture"));
  assert.deepEqual(ids(hits), [
    "BF-CONFIG-K8S-ALLOW-PRIVILEGE-ESCALATION",
    "BF-CONFIG-K8S-DANGEROUS-CAPABILITY",
    "BF-CONFIG-K8S-DANGEROUS-CAPABILITY",
    "BF-CONFIG-K8S-HOST-NAMESPACE",
    "BF-CONFIG-K8S-HOST-NAMESPACE",
    "BF-CONFIG-K8S-HOSTPATH",
    "BF-CONFIG-K8S-NO-RESOURCE-LIMITS",
    "BF-CONFIG-K8S-PRIVILEGED",
    "BF-CONFIG-K8S-RUN-AS-ROOT",
    "BF-CONFIG-K8S-RUN-AS-ROOT",
    "BF-CONFIG-K8S-UNPINNED-IMAGE",
    "BF-CONFIG-K8S-UNPINNED-IMAGE",
  ]);
  assert.equal(hits.find((h) => h.rule.id === "BF-CONFIG-K8S-PRIVILEGED")!.line, 18);
  assert.equal(hits.find((h) => h.rule.id === "BF-CONFIG-K8S-HOSTPATH")!.line, 12);
  const caps = hits.filter((h) => h.rule.id === "BF-CONFIG-K8S-DANGEROUS-CAPABILITY").map((h) => h.matched);
  assert.ok(caps.some((m) => m.endsWith("SYS_ADMIN")));
  assert.ok(caps.some((m) => m.endsWith("NET_ADMIN")));
});

test("hardened CronJob is clean", () => {
  assert.deepEqual(checkKubernetes(fixture("good-k8s.yaml.fixture")), []);
});

test("non-Kubernetes YAML is ignored", () => {
  assert.deepEqual(checkKubernetes("containers:\n  - name: x\n    image: y\n"), []);
});

test("runAsNonRoot false is flagged, pod-level true satisfies containers", () => {
  const mk = (podSc: string, sc: string): number =>
    count(
      checkKubernetes(`apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\nspec:\n${podSc}  containers:\n    - name: c\n      image: a:1\n      securityContext:\n${sc}        allowPrivilegeEscalation: false\n      resources:\n        limits: {cpu: 1, memory: 1Gi}\n`),
      "BF-CONFIG-K8S-RUN-AS-ROOT",
    );
  assert.equal(mk("", "        runAsNonRoot: false\n"), 1);
  assert.equal(mk("  securityContext:\n    runAsNonRoot: true\n", ""), 0);
  assert.equal(mk("", "        runAsUser: 1000\n"), 0);
});

test("Helm templates: missing-setting rules are skipped, explicit dangerous values are still reported", () => {
  const tpl = [
    "apiVersion: apps/v1",
    "kind: Deployment",
    "metadata:",
    "  name: {{ include \"app.fullname\" . }}",
    "spec:",
    "  template:",
    "    spec:",
    "      containers:",
    "        - name: app",
    "          image: \"{{ .Values.image.repository }}:{{ .Values.image.tag }}\"",
    "          securityContext:",
    "            {{- toYaml .Values.securityContext | nindent 12 }}",
    "        - name: debug",
    "          image: busybox:1.36",
    "          securityContext:",
    "            privileged: true",
  ].join("\n");
  const got = ids(checkKubernetes(tpl));
  assert.ok(!got.includes("BF-CONFIG-K8S-ALLOW-PRIVILEGE-ESCALATION"), got.join(","));
  assert.ok(!got.includes("BF-CONFIG-K8S-RUN-AS-ROOT"));
  assert.ok(!got.includes("BF-CONFIG-K8S-NO-RESOURCE-LIMITS"));
  assert.ok(!got.includes("BF-CONFIG-K8S-UNPINNED-IMAGE"));
  assert.ok(got.includes("BF-CONFIG-K8S-PRIVILEGED"));
});
