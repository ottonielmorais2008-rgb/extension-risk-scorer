import { fallbackSummary } from "./fallback.js";
import { createGeminiClient, getGeminiApiKey, getModelId, type EnvMap, type LlmClient } from "./gemini.js";
import { cors, methodOf, readJsonBody, tooLarge, type HttpRequest, type HttpResponse } from "./http.js";
import { parseJsonPayload } from "./json.js";
import { allow, clientIp } from "./rate-limit.js";
import {
  explainResponseSchema,
  parseExplainRequest,
  type ExplainRequest,
  type ExplainSuccess,
} from "./schemas.js";

export const EXPLAIN_LIMIT = 10;
export const EXPLAIN_WINDOW_MS = 60_000;

export interface ExplainDeps {
  env?: EnvMap;
  client?: LlmClient;
  now?: number;
}

const SYSTEM = `You explain a browser-extension manifest risk score in plain language.
Use only the provided JSON. Do not invent permissions, hosts, scores or findings.
Write 2-4 short sentences in English. Return JSON: {"summary": string}.`;

export async function executeExplain(
  input: unknown,
  deps: ExplainDeps = {},
): Promise<{ ok: true; result: ExplainSuccess } | { ok: false; status: number; error: string }> {
  const parsed = parseExplainRequest(input);
  if (!parsed.ok) return { ok: false, status: 400, error: parsed.error };

  const env = deps.env ?? process.env;
  const apiKey = getGeminiApiKey(env);
  const fallback = (notice: string): ExplainSuccess => ({
    mode: "fallback",
    summary: fallbackSummary(parsed.value),
    notice,
  });

  if (!apiKey) {
    return { ok: true, result: fallback("No API key is configured, so this used a local summary.") };
  }

  const client = deps.client ?? createGeminiClient(apiKey, getModelId(env));
  const user = JSON.stringify(compactPayload(parsed.value));

  const once = async (): Promise<string> => {
    const text = await client.complete({ system: SYSTEM, user });
    const json = parseJsonPayload(text);
    const out = explainResponseSchema.safeParse(json);
    if (!out.success) throw new Error("bad shape");
    return out.data.summary.trim();
  };

  try {
    try {
      const summary = await once();
      return { ok: true, result: { mode: "live", summary } };
    } catch {
      const summary = await once();
      return { ok: true, result: { mode: "live", summary } };
    }
  } catch {
    return { ok: true, result: fallback("The live model failed, so this used a local summary instead.") };
  }
}

function compactPayload(input: ExplainRequest) {
  return {
    name: input.name,
    manifest_version: input.manifest_version,
    score: input.score,
    band: input.band,
    findings: input.findings.map((finding) => ({
      id: finding.id,
      title: finding.title,
      severity: finding.severity,
      evidence: finding.evidence,
    })),
    issueCount: input.issues?.length ?? 0,
  };
}

export async function handleExplainHttp(
  req: HttpRequest,
  res: HttpResponse,
  deps: ExplainDeps = {},
): Promise<void> {
  cors(res);
  if (methodOf(req) === "OPTIONS") {
    res.status(204).json(null);
    return;
  }
  if (methodOf(req) !== "POST") {
    res.status(405).json({ error: "Use POST." });
    return;
  }
  if (tooLarge(req)) {
    res.status(413).json({ error: "The request is too large." });
    return;
  }
  const body = readJsonBody(req);
  if (!body.ok) {
    res.status(400).json({ error: body.error });
    return;
  }
  const ip = clientIp(req.headers ?? {}, req.socket?.remoteAddress ?? "unknown");
  if (!allow(`explain:${ip}`, EXPLAIN_LIMIT, EXPLAIN_WINDOW_MS, deps.now ?? Date.now())) {
    res.status(429).json({ error: "Too many explanations. Please wait a moment and try again." });
    return;
  }
  const result = await executeExplain(body.value, deps);
  if (!result.ok) {
    res.status(result.status).json({ error: result.error });
    return;
  }
  res.status(200).json(result.result);
}
