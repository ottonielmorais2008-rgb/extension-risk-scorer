import { z } from "zod";

export const SEVERITIES = ["critical", "high", "medium", "low"] as const;
export type Severity = (typeof SEVERITIES)[number];

export const RISK_BANDS = ["low", "medium", "high"] as const;
export type RiskBand = (typeof RISK_BANDS)[number];

export interface ParseIssue {
  path: string;
  message: string;
}

export interface Finding {
  id: string;
  title: string;
  severity: Severity;
  field: string;
  evidence: string;
  detail: string;
}

export interface Manifest {
  manifest_version?: number;
  name?: string;
  version?: string;
  description?: string;
  permissions: string[];
  optional_permissions: string[];
  host_permissions: string[];
  optional_host_permissions: string[];
  content_scripts: ContentScript[];
  background?: {
    scripts?: string[];
    service_worker?: string;
    persistent?: boolean;
  };
  content_security_policy?: string | { extension_pages?: string; sandbox?: string };
  externally_connectable?: {
    ids?: string[];
    matches?: string[];
  };
  web_accessible_resources?: unknown;
  update_url?: string;
  extras: Record<string, unknown>;
}

export interface ContentScript {
  matches: string[];
  js: string[];
  css: string[];
}

export interface ScoreReport {
  name?: string;
  manifest_version?: number;
  score: number;
  band: RiskBand;
  findings: Finding[];
  issues: ParseIssue[];
}

const stringArray = z.array(z.string());

const contentScriptSchema = z
  .object({
    matches: stringArray.optional(),
    js: stringArray.optional(),
    css: stringArray.optional(),
  })
  .passthrough();

const backgroundSchema = z
  .object({
    scripts: stringArray.optional(),
    service_worker: z.string().optional(),
    persistent: z.boolean().optional(),
  })
  .passthrough();

const cspObjectSchema = z
  .object({
    extension_pages: z.string().optional(),
    sandbox: z.string().optional(),
  })
  .passthrough();

const externallyConnectableSchema = z
  .object({
    ids: stringArray.optional(),
    matches: stringArray.optional(),
  })
  .passthrough();

export const rawManifestSchema = z
  .object({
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
    update_url: z.string().optional(),
  })
  .passthrough();

const findingSchema = z.object({
  id: z.string().min(1).max(80),
  title: z.string().min(1).max(160),
  severity: z.enum(SEVERITIES),
  evidence: z.string().min(1).max(800),
  detail: z.string().max(800).optional(),
});

export const explainRequestSchema = z.object({
  name: z.string().max(200).optional(),
  manifest_version: z.number().int().optional(),
  score: z.number().int().min(0).max(100),
  band: z.enum(RISK_BANDS),
  findings: z.array(findingSchema).max(40),
  issues: z
    .array(z.object({ path: z.string().max(120), message: z.string().max(300) }))
    .max(20)
    .optional(),
});

export const explainResponseSchema = z.object({
  summary: z.string().min(1).max(2000),
});

export type ExplainRequest = z.infer<typeof explainRequestSchema>;
export type ExplainSuccess = {
  mode: "live" | "fallback";
  summary: string;
  notice?: string;
};

function readStringArray(value: unknown, path: string, issues: ParseIssue[]): string[] {
  if (value == null) return [];
  if (!Array.isArray(value)) {
    issues.push({ path, message: `Expected an array of strings, got ${typeName(value)}.` });
    return [];
  }
  const result: string[] = [];
  value.forEach((item, index) => {
    if (typeof item === "string") {
      result.push(item);
      return;
    }
    issues.push({ path: `${path}[${index}]`, message: `Ignored a non-string value (${typeName(item)}).` });
  });
  return result;
}

function typeName(value: unknown): string {
  if (value == null) return "null";
  if (Array.isArray(value)) return "array";
  return typeof value;
}

export type ParseManifestResult =
  | { ok: true; manifest: Manifest; issues: ParseIssue[] }
  | { ok: false; error: string; issues: ParseIssue[] };

export function parseManifestJson(raw: string): ParseManifestResult {
  if (typeof raw !== "string" || !raw.trim()) {
    return { ok: false, error: "Paste a manifest.json document.", issues: [{ path: "", message: "The input is empty." }] };
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return {
      ok: false,
      error: "The text is not valid JSON.",
      issues: [{ path: "", message: "JSON.parse failed. Check for a missing comma, quote or bracket." }],
    };
  }
  if (parsed == null || typeof parsed !== "object" || Array.isArray(parsed)) {
    return {
      ok: false,
      error: "A Chrome extension manifest must be a JSON object.",
      issues: [{ path: "", message: `Expected an object, got ${typeName(parsed)}.` }],
    };
  }

  const issues: ParseIssue[] = [];
  const zod = rawManifestSchema.safeParse(parsed);
  if (!zod.success) {
    for (const issue of zod.error.issues) {
      issues.push({
        path: issue.path.join(".") || "",
        message: issue.message,
      });
    }
  }

  const rawObject = parsed as Record<string, unknown>;
  const data = (zod.success ? zod.data : rawObject) as Record<string, unknown>;

  if (data.manifest_version == null) {
    issues.push({ path: "manifest_version", message: "Missing manifest_version. Expected 2 or 3." });
  } else if (data.manifest_version !== 2 && data.manifest_version !== 3) {
    issues.push({
      path: "manifest_version",
      message: `Unusual manifest_version (${String(data.manifest_version)}). Expected 2 or 3.`,
    });
  }
  if (typeof data.name !== "string" || !data.name.trim()) {
    issues.push({ path: "name", message: "Missing name." });
  }
  if (data.version == null) {
    issues.push({ path: "version", message: "Missing version." });
  }

  const contentScripts: ContentScript[] = [];
  if (data.content_scripts != null) {
    if (!Array.isArray(data.content_scripts)) {
      issues.push({ path: "content_scripts", message: "Expected an array of content script objects." });
    } else {
      data.content_scripts.forEach((entry, index) => {
        const parsedScript = contentScriptSchema.safeParse(entry);
        if (!parsedScript.success) {
          issues.push({ path: `content_scripts[${index}]`, message: "Ignored a content script that was not an object." });
          return;
        }
        contentScripts.push({
          matches: parsedScript.data.matches ?? [],
          js: parsedScript.data.js ?? [],
          css: parsedScript.data.css ?? [],
        });
      });
    }
  }

  let background: Manifest["background"];
  if (data.background != null) {
    const parsedBackground = backgroundSchema.safeParse(data.background);
    if (!parsedBackground.success) {
      issues.push({ path: "background", message: "Ignored a background value that was not an object." });
    } else {
      background = {
        scripts: parsedBackground.data.scripts,
        service_worker: parsedBackground.data.service_worker,
        persistent: parsedBackground.data.persistent,
      };
    }
  }

  let csp: Manifest["content_security_policy"];
  if (typeof data.content_security_policy === "string") {
    csp = data.content_security_policy;
  } else if (data.content_security_policy != null) {
    const parsedCsp = cspObjectSchema.safeParse(data.content_security_policy);
    if (!parsedCsp.success) {
      issues.push({ path: "content_security_policy", message: "Ignored a CSP value that was not a string or object." });
    } else {
      csp = { extension_pages: parsedCsp.data.extension_pages, sandbox: parsedCsp.data.sandbox };
    }
  }

  let externally: Manifest["externally_connectable"];
  if (data.externally_connectable != null) {
    const parsedExt = externallyConnectableSchema.safeParse(data.externally_connectable);
    if (!parsedExt.success) {
      issues.push({ path: "externally_connectable", message: "Ignored a value that was not an object." });
    } else {
      externally = { ids: parsedExt.data.ids, matches: parsedExt.data.matches };
    }
  }

  const known = new Set([
    "manifest_version",
    "name",
    "version",
    "description",
    "permissions",
    "optional_permissions",
    "host_permissions",
    "optional_host_permissions",
    "content_scripts",
    "background",
    "content_security_policy",
    "externally_connectable",
    "web_accessible_resources",
    "update_url",
  ]);
  const extras: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(rawObject)) {
    if (!known.has(key)) extras[key] = value;
  }

  const manifest: Manifest = {
    manifest_version: typeof data.manifest_version === "number" ? data.manifest_version : undefined,
    name: typeof data.name === "string" ? data.name : undefined,
    version: data.version == null ? undefined : String(data.version),
    description: typeof data.description === "string" ? data.description : undefined,
    permissions: readStringArray(data.permissions, "permissions", issues),
    optional_permissions: readStringArray(data.optional_permissions, "optional_permissions", issues),
    host_permissions: readStringArray(data.host_permissions, "host_permissions", issues),
    optional_host_permissions: readStringArray(data.optional_host_permissions, "optional_host_permissions", issues),
    content_scripts: contentScripts,
    background,
    content_security_policy: csp,
    externally_connectable: externally,
    web_accessible_resources: data.web_accessible_resources,
    update_url: typeof data.update_url === "string" ? data.update_url : undefined,
    extras,
  };

  return { ok: true, manifest, issues };
}

export function parseExplainRequest(
  input: unknown,
): { ok: true; value: ExplainRequest } | { ok: false; error: string } {
  const parsed = explainRequestSchema.safeParse(input);
  if (!parsed.success) {
    const first = parsed.error.issues[0];
    const path = first?.path.join(".") ?? "";
    const message = first?.message ?? "Invalid request.";
    return { ok: false, error: path ? `${path}: ${message}` : message };
  }
  return { ok: true, value: parsed.data };
}
