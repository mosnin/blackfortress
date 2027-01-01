// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// A local OSV API stand-in for tests: POST /v1/querybatch and GET /v1/vulns/{id}.

import { createServer, type IncomingMessage, type Server } from "node:http";
import type { AddressInfo } from "node:net";

export interface StubQuery {
  package: { ecosystem: string; name: string };
  version: string;
  page_token?: string;
}

export interface StubOptions {
  /** Answers one query: the vulns list and an optional next page token. */
  query(q: StubQuery): { vulns: { id: string; modified?: string }[]; next_page_token?: string };
  vulns: Record<string, unknown>;
  /** Status codes to return, in order, before behaving normally (for retry tests). */
  failures?: number[];
}

export interface Stub {
  url: string;
  batches: StubQuery[][];
  vulnGets: string[];
  requests: number;
  close(): Promise<void>;
}

function body(req: IncomingMessage): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}

export async function startStub(opts: StubOptions): Promise<Stub> {
  const failures = [...(opts.failures ?? [])];
  const stub: Stub = { url: "", batches: [], vulnGets: [], requests: 0, close: async () => undefined };
  const server: Server = createServer((req, res) => {
    stub.requests++;
    void (async () => {
      const text = await body(req);
      const fail = failures.shift();
      if (fail !== undefined) {
        res.writeHead(fail, { "content-type": "application/json" });
        res.end("{}");
        return;
      }
      if (req.method === "POST" && req.url === "/v1/querybatch") {
        const parsed = JSON.parse(text) as { queries: StubQuery[] };
        stub.batches.push(parsed.queries);
        const results = parsed.queries.map((q) => {
          const r = opts.query(q);
          return r.vulns.length === 0 && !r.next_page_token ? {} : r;
        });
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ results }));
        return;
      }
      const m = /^\/v1\/vulns\/(.+)$/.exec(req.url ?? "");
      if (req.method === "GET" && m) {
        const id = decodeURIComponent(m[1]!);
        stub.vulnGets.push(id);
        const v = opts.vulns[id];
        if (!v) {
          res.writeHead(404, { "content-type": "application/json" });
          res.end(JSON.stringify({ code: 5, message: "Bug not found." }));
          return;
        }
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify(v));
        return;
      }
      res.writeHead(404);
      res.end();
    })();
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  stub.url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  stub.close = () => new Promise<void>((r) => server.close(() => r()));
  return stub;
}
