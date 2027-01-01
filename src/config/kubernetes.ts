// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// Kubernetes manifest checks. Any mapping with a "containers" sequence is
// treated as a pod spec, which covers Pods, workload templates, CronJobs and
// List documents without a per-kind table.

import type { ConfigRule, Hit } from "./rule.js";
import { imageTagProblem } from "./rule.js";
import type { YamlMap, YamlNode } from "./yaml.js";
import { getPath, isFalse, isMap, isSeq, isTrue, mapEntry, mapGet, parseYaml, scalarText, seqItems, stripComment, walkYaml } from "./yaml.js";

export const K8S_RULES = {
  privileged: {
    id: "BF-CONFIG-K8S-PRIVILEGED",
    title: "Privileged container",
    description: "A privileged container has every capability and access to host devices; escaping to the node is trivial.",
    severity: "high",
    cwe: ["CWE-250"],
    remediation: "Remove securityContext.privileged: true and grant only the specific capabilities needed.",
  },
  privEscalation: {
    id: "BF-CONFIG-K8S-ALLOW-PRIVILEGE-ESCALATION",
    title: "Privilege escalation not disabled",
    description: "allowPrivilegeEscalation is not set to false, so setuid binaries can gain more privileges than the parent process.",
    severity: "medium",
    cwe: ["CWE-269"],
    remediation: "Set securityContext.allowPrivilegeEscalation: false on every container.",
  },
  runAsRoot: {
    id: "BF-CONFIG-K8S-RUN-AS-ROOT",
    title: "Container may run as root",
    description: "Neither the container nor the pod sets runAsNonRoot: true (or it runs as UID 0), so the container can run as root.",
    severity: "medium",
    cwe: ["CWE-250"],
    remediation: "Set securityContext.runAsNonRoot: true and a non-zero runAsUser.",
  },
  hostNamespace: {
    id: "BF-CONFIG-K8S-HOST-NAMESPACE",
    title: "Pod shares a host namespace",
    description: "hostNetwork, hostPID or hostIPC lets the pod see and interact with host processes or network interfaces.",
    severity: "high",
    cwe: ["CWE-668"],
    remediation: "Remove hostNetwork, hostPID and hostIPC unless the workload is a vetted node agent.",
  },
  hostPath: {
    id: "BF-CONFIG-K8S-HOSTPATH",
    title: "hostPath volume",
    description: "hostPath volumes mount the node filesystem into the pod and are a common container escape path.",
    severity: "medium",
    cwe: ["CWE-668"],
    remediation: "Use persistent volumes, configMaps or emptyDir instead of hostPath.",
  },
  dangerousCaps: {
    id: "BF-CONFIG-K8S-DANGEROUS-CAPABILITY",
    title: "Dangerous Linux capability added",
    description: "SYS_ADMIN, NET_ADMIN and ALL grant near-root control over the kernel or network stack.",
    severity: "high",
    cwe: ["CWE-250"],
    remediation: "Drop ALL capabilities and add back only narrow ones such as NET_BIND_SERVICE.",
  },
  latestImage: {
    id: "BF-CONFIG-K8S-UNPINNED-IMAGE",
    title: "Container image is not pinned",
    description: "The image uses the latest tag or no tag, so nodes may run different code over time.",
    severity: "medium",
    cwe: ["CWE-1357"],
    remediation: "Pin the image to a version tag and digest (image:1.2.3@sha256:...).",
  },
  noLimits: {
    id: "BF-CONFIG-K8S-NO-RESOURCE-LIMITS",
    title: "Container has no resource limits",
    description: "Without CPU and memory limits a single container can exhaust node resources.",
    severity: "low",
    cwe: ["CWE-770"],
    remediation: "Set resources.limits.cpu and resources.limits.memory.",
  },
} satisfies Record<string, ConfigRule>;

const DANGEROUS_CAPS = new Set(["SYS_ADMIN", "NET_ADMIN", "ALL"]);

/** True when a YAML document looks like a Kubernetes object. */
export function isK8sDocument(doc: YamlNode): boolean {
  return isMap(doc) && scalarText(mapGet(doc, "apiVersion")) !== undefined && scalarText(mapGet(doc, "kind")) !== undefined;
}

/**
 * A Helm chart template or other Go-templated manifest: its settings come
 * from values files at render time, so a missing setting here proves nothing.
 */
export function isTemplatedManifest(text: string): boolean {
  return text.split(/\r\n|\n|\r/).some((l) => /\{\{[-\s.]/.test(stripComment(l)));
}

export function checkKubernetes(text: string): Hit[] {
  const hits: Hit[] = [];
  const templated = isTemplatedManifest(text);
  for (const doc of parseYaml(text)) {
    if (!isK8sDocument(doc)) continue;
    const name = scalarText(getPath(doc, ["metadata", "name"])) ?? "";
    const kind = scalarText(mapGet(doc, "kind")) ?? "";
    walkYaml(doc, (n) => {
      if (isMap(n) && isSeq(mapGet(n, "containers"))) checkPodSpec(n, `${kind}/${name}`, hits, templated);
    });
  }
  return hits;
}

function checkPodSpec(spec: YamlMap, owner: string, hits: Hit[], templated: boolean): void {
  for (const key of ["hostNetwork", "hostPID", "hostIPC"]) {
    const e = mapEntry(spec, key);
    if (e && isTrue(e.value)) hits.push({ rule: K8S_RULES.hostNamespace, line: e.keyLine, snippet: `${key}: true`, matched: `${owner}:${key}`, detail: `${key} is true.` });
  }
  for (const v of seqItems(mapGet(spec, "volumes"))) {
    const hp = mapEntry(v, "hostPath");
    if (hp) {
      const path = scalarText(getPath(v, ["hostPath", "path"])) ?? "";
      const key = { line: hp.keyLine, text: "hostPath:" };
      hits.push({ rule: K8S_RULES.hostPath, line: hp.keyLine, snippet: path === "" ? key.text : `path: ${path}`, matched: `${owner}:${scalarText(mapGet(v, "name")) ?? path}`, ...(path === "" ? {} : { restsOn: [key] }) });
    }
  }
  const podSc = mapGet(spec, "securityContext");
  for (const listKey of ["initContainers", "containers", "ephemeralContainers"]) {
    for (const c of seqItems(mapGet(spec, listKey))) {
      if (isMap(c)) checkContainer(c, podSc, `${owner}:${scalarText(mapGet(c, "name")) ?? String(c.line)}`, listKey, hits, templated);
    }
  }
}

/**
 * In a templated manifest only explicit dangerous values are reported
 * (privileged: true, added capabilities, host namespaces, hostPath); rules
 * about missing settings are skipped because values files may supply them.
 */
function checkContainer(c: YamlMap, podSc: YamlNode | undefined, id: string, listKey: string, hits: Hit[], templated: boolean): void {
  const sc = mapGet(c, "securityContext");
  const line = c.line;
  const label = scalarText(mapGet(c, "name")) ?? "container";
  const priv = mapEntry(sc, "privileged");
  if (priv && isTrue(priv.value)) hits.push({ rule: K8S_RULES.privileged, line: priv.keyLine, snippet: "privileged: true", matched: id });
  if (!templated && !isFalse(mapGet(sc, "allowPrivilegeEscalation"))) {
    hits.push({ rule: K8S_RULES.privEscalation, line, anchor: true, snippet: `name: ${label}`, matched: id });
  }
  const nonRoot = mapEntry(sc, "runAsNonRoot") ?? mapEntry(podSc, "runAsNonRoot");
  const uid = scalarText(mapGet(sc, "runAsUser")) ?? scalarText(mapGet(podSc, "runAsUser"));
  const uidNonZero = uid !== undefined && /^\d+$/.test(uid) && uid !== "0";
  if (uid === "0") hits.push({ rule: K8S_RULES.runAsRoot, line, anchor: true, snippet: `name: ${label}`, matched: id, detail: "runAsUser is 0." });
  else if (!templated && !(nonRoot && isTrue(nonRoot.value)) && !uidNonZero) hits.push({ rule: K8S_RULES.runAsRoot, line: nonRoot?.keyLine ?? line, anchor: true, snippet: `name: ${label}`, matched: id });
  const add = mapEntry(mapGet(sc, "capabilities"), "add");
  for (const cap of seqItems(add?.value)) {
    const v = (scalarText(cap) ?? "").toUpperCase().replace(/^CAP_/, "");
    if (DANGEROUS_CAPS.has(v)) hits.push({ rule: K8S_RULES.dangerousCaps, line: cap.line, snippet: `- ${scalarText(cap)}`, matched: `${id}:${v}`, detail: `Capability ${v} is added.`, restsOn: [{ line: add!.keyLine, text: "add:" }] });
  }
  const imageNode = mapGet(c, "image");
  const image = scalarText(imageNode);
  if (image && imageNode && !image.includes("{{")) {
    const problem = imageTagProblem(image);
    if (problem) hits.push({ rule: K8S_RULES.latestImage, line: imageNode.line, snippet: `image: ${image}`, matched: `${id}:${image}` });
  }
  if (listKey !== "ephemeralContainers" && !templated) {
    const limits = getPath(c, ["resources", "limits"]);
    if (!isMap(limits) || !mapGet(limits, "memory") || !mapGet(limits, "cpu")) {
      hits.push({ rule: K8S_RULES.noLimits, line, anchor: true, snippet: `name: ${label}`, matched: id });
    }
  }
}
