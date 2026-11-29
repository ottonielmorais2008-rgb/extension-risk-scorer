// src/lib/fallback.ts
function listTitles(findings, limit = 3) {
  const titles = findings.slice(0, limit).map((finding) => finding.title.toLowerCase());
  if (titles.length === 0) return "";
  if (titles.length === 1) return titles[0];
  if (titles.length === 2) return `${titles[0]} and ${titles[1]}`;
  return `${titles[0]}, ${titles[1]} and ${titles[2]}`;
}
function fallbackSummary(input) {
  const label = input.name?.trim() ? `"${input.name.trim()}"` : "This manifest";
  if (input.findings.length === 0) {
    return `${label} scored ${input.score}/100 (${input.band} risk). The rules engine did not flag any of the watched permissions or patterns. This is not a complete review of the extension's code.`;
  }
  const top = listTitles(input.findings);
  const counted = input.findings.length === 1 ? "1 finding" : `${input.findings.length} findings`;
  return `${label} scored ${input.score}/100, which is ${input.band} risk, from ${counted}. The highest-priority flags include ${top}. Each finding is tied to an exact field in the manifest. This is a rules-based review, not a full audit of the extension's code.`;
}

// src/lib/gemini.ts
var DEFAULT_MODEL = "gemini-3.5-flash-lite";
function getGeminiApiKey(env = process.env) {
  const key = env.GEMINI_API_KEY ?? env.GOOGLE_GENERATIVE_AI_API_KEY ?? env.GOOGLE_API_KEY;
  if (!key || !key.trim()) return void 0;
  return key.trim();
}
function getModelId(env = process.env) {
  return env.GOOGLE_MODEL?.trim() || DEFAULT_MODEL;
}
function createGeminiClient(apiKey, model, fetchFn = fetch) {
  return {
    async complete({ system, user }) {
      return callGemini({ system, user, model, apiKey, fetchFn });
    }
  };
}
async function callGemini(options) {
  const fetchFn = options.fetchFn ?? fetch;
  const url = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(options.model)}:generateContent`;
  const response = await fetchFn(url, {
    method: "POST",
    headers: { "Content-Type": "application/json", "x-goog-api-key": options.apiKey },
    body: JSON.stringify({
      systemInstruction: { parts: [{ text: options.system }] },
      contents: [{ role: "user", parts: [{ text: options.user }] }],
      generationConfig: {
        temperature: 0.2,
        maxOutputTokens: 3072,
        responseMimeType: "application/json"
      }
    })
  });
  if (!response.ok) throw new Error("The model service is unavailable right now.");
  const payload = await response.json();
  const text = payload.candidates?.[0]?.content?.parts?.map((part) => part.text ?? "").join("").trim();
  if (!text) throw new Error("The model returned an empty response.");
  return text;
}

// src/lib/http.ts
var MAX_BODY_BYTES = 8e4;
function methodOf(req) {
  return (req.method ?? "GET").toUpperCase();
}
function header(req, name) {
  const value = req.headers?.[name] ?? req.headers?.[name.toLowerCase()];
  if (Array.isArray(value)) return value[0];
  return value;
}
function byteLength(value) {
  return new TextEncoder().encode(value).length;
}
function tooLarge(req, max = MAX_BODY_BYTES) {
  const length = header(req, "content-length");
  if (length && Number(length) > max) return true;
  if (typeof req.body === "string" && byteLength(req.body) > max) return true;
  return false;
}
function readJsonBody(req) {
  if (req.body == null || req.body === "") {
    return { ok: false, error: "Invalid JSON body." };
  }
  if (typeof req.body === "string") {
    try {
      return { ok: true, value: JSON.parse(req.body) };
    } catch {
      return { ok: false, error: "Invalid JSON body." };
    }
  }
  return { ok: true, value: req.body };
}
function cors(res) {
  res.setHeader?.("Access-Control-Allow-Origin", "*");
  res.setHeader?.("Access-Control-Allow-Methods", "POST, OPTIONS");
  res.setHeader?.("Access-Control-Allow-Headers", "Content-Type");
}

// src/lib/json.ts
function parseJsonPayload(text) {
  if (typeof text !== "string" || !text.trim()) {
    throw new Error("The model returned an empty response.");
  }
  const trimmed = text.trim();
  const fenced = trimmed.match(/```(?:json)?\s*([\s\S]*?)```/i);
  const raw = (fenced ? fenced[1] : trimmed).trim();
  const start = raw.indexOf("{");
  const end = raw.lastIndexOf("}");
  if (start === -1 || end === -1 || end <= start) {
    throw new Error("The model response did not contain a JSON object.");
  }
  try {
    return JSON.parse(raw.slice(start, end + 1));
  } catch {
    throw new Error("The model response was not valid JSON.");
  }
}

// src/lib/rate-limit.ts
var hits = /* @__PURE__ */ new Map();
function allow(key, limit = 20, windowMs = 6e4, now = Date.now()) {
  const recent = (hits.get(key) ?? []).filter((time) => now - time < windowMs);
  if (recent.length >= limit) {
    hits.set(key, recent);
    return false;
  }
  recent.push(now);
  hits.set(key, recent);
  if (hits.size > 5e3) hits.clear();
  return true;
}
function clientIp(headers, fallback = "unknown") {
  const forwarded = headers["x-forwarded-for"];
  const value = Array.isArray(forwarded) ? forwarded[0] : forwarded;
  if (value && value.trim()) return value.split(",")[0].trim();
  const real = headers["x-real-ip"];
  const realValue = Array.isArray(real) ? real[0] : real;
  if (realValue && realValue.trim()) return realValue.trim();
  return fallback;
}

// src/lib/schemas.ts
import { z } from "zod";
var SEVERITIES = ["critical", "high", "medium", "low"];
var RISK_BANDS = ["low", "medium", "high"];
var stringArray = z.array(z.string());
var contentScriptSchema = z.object({
  matches: stringArray.optional(),
  js: stringArray.optional(),
  css: stringArray.optional()
}).passthrough();
var backgroundSchema = z.object({
  scripts: stringArray.optional(),
  service_worker: z.string().optional(),
  persistent: z.boolean().optional()
}).passthrough();
var cspObjectSchema = z.object({
  extension_pages: z.string().optional(),
  sandbox: z.string().optional()
}).passthrough();
var externallyConnectableSchema = z.object({
  ids: stringArray.optional(),
  matches: stringArray.optional()
}).passthrough();
var rawManifestSchema = z.object({
  manifest_version: z.number().int().optional(),
  name: z.string().optional(),
  version: z.union([z.string(), z.number()]).optional(),
  description: z.string().optional(),
  permissions: z.unknown().optional(),
  optional_permissions: z.unknown().optional(),
  host_permissions: z.unknown().optional(),
  optional_host_permissions: z.unknown().optional(),
  content_scripts: z.unknown().optional(),
  background: z.unknown().optional(),
  content_security_policy: z.union([z.string(), cspObjectSchema, z.unknown()]).optional(),
  externally_connectable: z.unknown().optional(),
  web_accessible_resources: z.unknown().optional(),
  update_url: z.string().optional()
}).passthrough();
var findingSchema = z.object({
  id: z.string().min(1).max(80),
  title: z.string().min(1).max(160),
  severity: z.enum(SEVERITIES),
  evidence: z.string().min(1).max(800),
  detail: z.string().max(800).optional()
});
var explainRequestSchema = z.object({
  name: z.string().max(200).optional(),
  manifest_version: z.number().int().optional(),
  score: z.number().int().min(0).max(100),
  band: z.enum(RISK_BANDS),
  findings: z.array(findingSchema).max(40),
  issues: z.array(z.object({ path: z.string().max(120), message: z.string().max(300) })).max(20).optional()
});
var explainResponseSchema = z.object({
  summary: z.string().min(1).max(2e3)
});
function parseExplainRequest(input) {
  const parsed = explainRequestSchema.safeParse(input);
  if (!parsed.success) {
    const first = parsed.error.issues[0];
    const path = first?.path.join(".") ?? "";
    const message = first?.message ?? "Invalid request.";
    return { ok: false, error: path ? `${path}: ${message}` : message };
  }
  return { ok: true, value: parsed.data };
}

// src/lib/api.ts
var EXPLAIN_LIMIT = 10;
var EXPLAIN_WINDOW_MS = 6e4;
var SYSTEM = `You explain a browser-extension manifest risk score in plain language.
Use only the provided JSON. Do not invent permissions, hosts, scores or findings.
Write 2-4 short sentences in English. Return JSON: {"summary": string}.`;
async function executeExplain(input, deps = {}) {
  const parsed = parseExplainRequest(input);
  if (!parsed.ok) return { ok: false, status: 400, error: parsed.error };
  const env = deps.env ?? process.env;
  const apiKey = getGeminiApiKey(env);
  const fallback = (notice) => ({
    mode: "fallback",
    summary: fallbackSummary(parsed.value),
    notice
  });
  if (!apiKey) {
    return { ok: true, result: fallback("No API key is configured, so this used a local summary.") };
  }
  const client = deps.client ?? createGeminiClient(apiKey, getModelId(env));
  const user = JSON.stringify(compactPayload(parsed.value));
  const once = async () => {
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
function compactPayload(input) {
  return {
    name: input.name,
    manifest_version: input.manifest_version,
    score: input.score,
    band: input.band,
    findings: input.findings.map((finding) => ({
      id: finding.id,
      title: finding.title,
      severity: finding.severity,
      evidence: finding.evidence
    })),
    issueCount: input.issues?.length ?? 0
  };
}
async function handleExplainHttp(req, res, deps = {}) {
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

// server/explain.ts
var maxDuration = 30;
async function handler(req, res) {
  await handleExplainHttp(req, res);
}
export {
  handler as default,
  maxDuration
};
