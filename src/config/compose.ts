// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// docker-compose checks.

import type { ConfigRule, Hit } from "./rule.js";
import { isMap, isTrue, mapEntry, mapGet, parseYaml, scalarText, seqItems } from "./yaml.js";

export const COMPOSE_RULES = {
  privileged: {
    id: "BF-CONFIG-COMPOSE-PRIVILEGED",
    title: "Compose service runs privileged",
    description: "privileged: true gives the container full access to the host's devices and kernel capabilities.",
    severity: "high",
    cwe: ["CWE-250"],
    remediation: "Remove privileged: true and add only the specific capabilities the service needs with cap_add.",
  },
  hostNetwork: {
    id: "BF-CONFIG-COMPOSE-HOST-NETWORK",
    title: "Compose service uses the host network",
    description: "network_mode: host removes network isolation between the container and the host.",
    severity: "medium",
    cwe: ["CWE-668"],
    remediation: "Use a bridge network and publish only the ports the service needs.",
  },
  dockerSocket: {
    id: "BF-CONFIG-COMPOSE-DOCKER-SOCKET",
    title: "Docker socket mounted into a container",
    description: "Access to the Docker socket is equivalent to root on the host.",
    severity: "high",
    cwe: ["CWE-250"],
    remediation: "Do not mount docker.sock; if the service needs the Docker API, use a restricted socket proxy.",
  },
} satisfies Record<string, ConfigRule>;

export function isComposePath(path: string): boolean {
  const base = path.slice(path.lastIndexOf("/") + 1);
  return /^(docker-)?compose([.-][\w.-]+)?\.ya?ml$/i.test(base);
}

export function checkCompose(text: string): Hit[] {
  const hits: Hit[] = [];
  for (const doc of parseYaml(text)) {
    const services = mapGet(doc, "services");
    if (!isMap(services)) continue;
    for (const svc of services.entries) {
      const s = svc.value;
      if (!isMap(s)) continue;
      const priv = mapEntry(s, "privileged");
      if (priv && isTrue(priv.value)) hits.push({ rule: COMPOSE_RULES.privileged, line: priv.keyLine, snippet: "privileged: true", matched: svc.key });
      const net = mapEntry(s, "network_mode");
      if (net && scalarText(net.value) === "host") hits.push({ rule: COMPOSE_RULES.hostNetwork, line: net.keyLine, snippet: "network_mode: host", matched: svc.key });
      for (const v of seqItems(mapGet(s, "volumes"))) {
        const src = isMap(v) ? (scalarText(mapGet(v, "source")) ?? "") : (scalarText(v) ?? "");
        if (/docker\.sock/.test(src)) hits.push({ rule: COMPOSE_RULES.dockerSocket, line: v.line, snippet: src, matched: `${svc.key}:${src}` });
      }
    }
  }
  return hits;
}
