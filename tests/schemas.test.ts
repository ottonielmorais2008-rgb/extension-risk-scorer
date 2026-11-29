import { describe, expect, it } from "vitest";
import { parseExplainRequest, parseManifestJson } from "../src/lib/schemas.js";

describe("parseManifestJson", () => {
  it("accepts a valid Manifest V3 document and keeps unknown fields", () => {
    const result = parseManifestJson(
      JSON.stringify({
        manifest_version: 3,
        name: "Notes",
        version: "1.0.0",
        permissions: ["storage"],
        action: { default_popup: "popup.html" },
      }),
    );
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(result.manifest.name).toBe("Notes");
    expect(result.manifest.permissions).toEqual(["storage"]);
    expect(result.manifest.extras.action).toEqual({ default_popup: "popup.html" });
    expect(result.issues).toEqual([]);
  });

  it("accepts a Manifest V2 document", () => {
    const result = parseManifestJson(
      JSON.stringify({
        manifest_version: 2,
        name: "Legacy",
        version: 2,
        permissions: ["storage", "https://example.com/*"],
        background: { scripts: ["bg.js"], persistent: false },
        content_security_policy: "script-src 'self'; object-src 'self'",
      }),
    );
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(result.manifest.manifest_version).toBe(2);
    expect(result.manifest.version).toBe("2");
    expect(result.manifest.background?.scripts).toEqual(["bg.js"]);
  });

  it("reports invalid JSON and empty input", () => {
    const empty = parseManifestJson("  ");
    expect(empty.ok).toBe(false);
    if (empty.ok) return;
    expect(empty.error).toMatch(/paste a manifest/i);

    const broken = parseManifestJson("{ name: true }");
    expect(broken.ok).toBe(false);
    if (broken.ok) return;
    expect(broken.error).toMatch(/not valid JSON/i);
    expect(broken.issues[0]?.message).toMatch(/JSON.parse/i);
  });

  it("rejects a non-object payload", () => {
    const result = parseManifestJson("[]");
    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.error).toMatch(/json object/i);
  });

  it("is tolerant: missing fields and bad arrays become issues, not hard failures", () => {
    const result = parseManifestJson(
      JSON.stringify({
        permissions: ["tabs", 12, "cookies"],
        optional_permissions: "debugger",
        content_scripts: [{ matches: ["https://example.com/*"] }, "nope"],
      }),
    );
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(result.manifest.permissions).toEqual(["tabs", "cookies"]);
    expect(result.manifest.optional_permissions).toEqual([]);
    expect(result.manifest.content_scripts).toHaveLength(1);
    const paths = result.issues.map((issue) => issue.path);
    expect(paths).toEqual(expect.arrayContaining(["manifest_version", "name", "version", "permissions[1]", "optional_permissions", "content_scripts[1]"]));
  });
});

describe("parseExplainRequest", () => {
  it("accepts a compact scored payload", () => {
    const parsed = parseExplainRequest({
      score: 8,
      band: "low",
      findings: [{ id: "tabs", title: "Tabs access", severity: "medium", evidence: 'permissions: "tabs"' }],
    });
    expect(parsed.ok).toBe(true);
  });

  it("rejects an out-of-range score", () => {
    const parsed = parseExplainRequest({ score: 120, band: "high", findings: [] });
    expect(parsed.ok).toBe(false);
    if (parsed.ok) return;
    expect(parsed.error).toMatch(/score/i);
  });
});
