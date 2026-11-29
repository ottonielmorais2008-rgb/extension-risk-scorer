import { afterEach, describe, expect, it } from "vitest";
import { EXPLAIN_LIMIT, executeExplain, handleExplainHttp } from "../src/lib/api.js";
import { fallbackSummary } from "../src/lib/fallback.js";
import { resetRateLimit } from "../src/lib/rate-limit.js";
import { FakeResponse, post, queueClient, sampleRequest } from "./helpers.js";

afterEach(() => {
  resetRateLimit();
});

describe("handleExplainHttp", () => {
  it("answers OPTIONS and rejects methods other than POST", async () => {
    const options = new FakeResponse();
    await handleExplainHttp({ method: "OPTIONS", headers: {} }, options);
    expect(options.statusCode).toBe(204);

    const get = new FakeResponse();
    await handleExplainHttp({ method: "GET", headers: {} }, get);
    expect(get.statusCode).toBe(405);
  });

  it("rejects invalid JSON and oversized bodies", async () => {
    const bad = new FakeResponse();
    await handleExplainHttp(post("{"), bad);
    expect(bad.statusCode).toBe(400);

    const huge = new FakeResponse();
    await handleExplainHttp(post("{}", { headers: { "content-length": "90000" } }), huge);
    expect(huge.statusCode).toBe(413);
  });

  it("rate-limits repeated requests from the same client", async () => {
    for (let i = 0; i < EXPLAIN_LIMIT; i += 1) {
      const res = new FakeResponse();
      await handleExplainHttp(post(sampleRequest), res, { env: {}, now: 1_000 });
      expect(res.statusCode).toBe(200);
    }
    const blocked = new FakeResponse();
    await handleExplainHttp(post(sampleRequest), blocked, { env: {}, now: 1_000 });
    expect(blocked.statusCode).toBe(429);
  });
});

describe("executeExplain", () => {
  it("uses a local fallback when no key is configured", async () => {
    const result = await executeExplain(sampleRequest, { env: {} });
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(result.result.mode).toBe("fallback");
    expect(result.result.summary).toBe(fallbackSummary(sampleRequest));
    expect(result.result.summary).toMatch(/Inbox Helper/);
    expect(result.result.notice).toMatch(/no api key/i);
  });

  it("uses a mocked live model and retries once after a bad shape", async () => {
    const result = await executeExplain(sampleRequest, {
      env: { GEMINI_API_KEY: "test-key" },
      client: queueClient(["not-json", '{"summary":"A concise live summary of the risk score."}']),
    });
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(result.result.mode).toBe("live");
    expect(result.result.summary).toMatch(/concise live summary/);
  });

  it("falls back locally when the live model fails twice", async () => {
    const result = await executeExplain(sampleRequest, {
      env: { GEMINI_API_KEY: "test-key" },
      client: queueClient([new Error("down"), new Error("down")]),
    });
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(result.result.mode).toBe("fallback");
    expect(result.result.summary).toMatch(/Inbox Helper/);
    expect(result.result.notice).toMatch(/live model failed/i);
  });

  it("rejects an invalid request body", async () => {
    const result = await executeExplain({ score: -1, band: "low", findings: [] });
    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.status).toBe(400);
  });
});
