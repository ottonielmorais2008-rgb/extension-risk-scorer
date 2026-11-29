import type { HttpRequest, HttpResponse } from "../src/lib/http.js";
import type { LlmClient } from "../src/lib/gemini.js";
import type { ExplainRequest } from "../src/lib/schemas.js";

export class FakeResponse implements HttpResponse {
  statusCode = 200;
  body: unknown = undefined;
  headers: Record<string, string> = {};

  status(code: number) {
    this.statusCode = code;
    return this;
  }

  json(body: unknown) {
    this.body = body;
  }

  setHeader(name: string, value: string) {
    this.headers[name] = value;
  }
}

export function post(body: unknown, extra: Partial<HttpRequest> = {}): HttpRequest {
  return {
    method: "POST",
    headers: { "content-type": "application/json", ...(extra.headers ?? {}) },
    body: typeof body === "string" ? body : JSON.stringify(body),
    socket: { remoteAddress: "127.0.0.1" },
    ...extra,
  };
}

export function queueClient(replies: Array<string | Error>): LlmClient {
  const queue = [...replies];
  return {
    async complete() {
      const next = queue.shift();
      if (next == null) throw new Error("no more replies");
      if (next instanceof Error) throw next;
      return next;
    },
  };
}

export const sampleRequest: ExplainRequest = {
  name: "Inbox Helper (example)",
  manifest_version: 3,
  score: 32,
  band: "medium",
  findings: [
    {
      id: "cookies",
      title: "Cookie access",
      severity: "high",
      evidence: 'permissions: "cookies"',
      detail: "Cookie access can read session tokens.",
    },
    {
      id: "tabs",
      title: "Tabs access",
      severity: "medium",
      evidence: 'permissions: "tabs"',
      detail: "The tabs permission can read URLs.",
    },
  ],
};
