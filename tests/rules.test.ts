import { describe, expect, it } from "vitest";
import { EXAMPLES } from "../src/lib/examples.js";
import { analyzeManifest, isBroadHost, scoreManifest } from "../src/lib/rules.js";
import { parseManifestJson } from "../src/lib/schemas.js";

function scoreSource(source: string) {
  const parsed = parseManifestJson(source);
  if (!parsed.ok) throw new Error(parsed.error);
  return scoreManifest(parsed.manifest, parsed.issues);
}

function idsOf(source: string): string[] {
  return scoreSource(source).findings.map((finding) => finding.id);
}

describe("isBroadHost", () => {
  it("flags <all_urls> and other catch-all patterns", () => {
    expect(isBroadHost("<all_urls>")).toBe(true);
    expect(isBroadHost("*://*/*")).toBe(true);
    expect(isBroadHost("https://*/*")).toBe(true);
    expect(isBroadHost("https://mail.example.com/*")).toBe(false);
  });
});

describe("analyzeManifest", () => {
  it("flags the main risky permissions and records the exact field", () => {
    const parsed = parseManifestJson(
      JSON.stringify({
        manifest_version: 3,
        name: "Lab",
        version: "1",
        permissions: [
          "cookies",
          "webRequest",
          "webRequestBlocking",
          "scripting",
          "tabs",
          "history",
          "downloads",
          "nativeMessaging",
          "debugger",
          "clipboardRead",
        ],
        host_permissions: ["<all_urls>"],
      }),
    );
    expect(parsed.ok).toBe(true);
    if (!parsed.ok) return;
    const findings = analyzeManifest(parsed.manifest);
    const ids = new Set(findings.map((finding) => finding.id));
    for (const id of [
      "cookies",
      "webRequest",
      "webRequestBlocking",
      "scripting",
      "tabs",
      "history",
      "downloads",
      "nativeMessaging",
      "debugger",
      "clipboardRead",
      "broad-hosts",
    ]) {
      expect(ids.has(id), id).toBe(true);
    }
    const cookies = findings.find((finding) => finding.id === "cookies");
    expect(cookies?.evidence).toBe('permissions: "cookies"');
    expect(cookies?.field).toBe("permissions");
    const hosts = findings.find((finding) => finding.id === "broad-hosts");
    expect(hosts?.evidence).toBe('host_permissions: "<all_urls>"');
  });

  it("flags content scripts on all sites, unsafe-eval, remote code and external wildcards", () => {
    const parsed = parseManifestJson(
      JSON.stringify({
        manifest_version: 2,
        name: "Lab",
        version: "1",
        content_scripts: [{ matches: ["*://*/*"], js: ["https://evil.example/hook.js"] }],
        content_security_policy: "script-src 'self' 'unsafe-eval'; object-src 'self'",
        externally_connectable: { ids: ["*"], matches: ["<all_urls>"] },
        background: { scripts: ["https://evil.example/bg.js"] },
      }),
    );
    expect(parsed.ok).toBe(true);
    if (!parsed.ok) return;
    const ids = new Set(analyzeManifest(parsed.manifest).map((finding) => finding.id));
    expect(ids.has("content-scripts-all-sites")).toBe(true);
    expect(ids.has("unsafe-eval")).toBe(true);
    expect(ids.has("remote-code")).toBe(true);
    expect(ids.has("externally-connectable-ids")).toBe(true);
    expect(ids.has("externally-connectable-matches")).toBe(true);
  });

  it("does not flag a tightly scoped low-risk manifest", () => {
    const ids = idsOf(EXAMPLES[0]!.source);
    expect(ids).toEqual([]);
  });

  it("flags optional dangerous permissions and file:// hosts", () => {
    const parsed = parseManifestJson(
      JSON.stringify({
        manifest_version: 3,
        name: "Lab",
        version: "1",
        optional_permissions: ["history"],
        optional_host_permissions: ["file:///*"],
      }),
    );
    expect(parsed.ok).toBe(true);
    if (!parsed.ok) return;
    const findings = analyzeManifest(parsed.manifest);
    expect(findings.some((finding) => finding.id === "optional-history")).toBe(true);
    const file = findings.find((finding) => finding.id === "file-scheme");
    expect(file?.severity).toBe("high");
    expect(file?.evidence).toBe('optional_host_permissions: "file:///*"');
  });

  it("does not double-count the same permission in one list", () => {
    const parsed = parseManifestJson(
      JSON.stringify({
        manifest_version: 3,
        name: "Lab",
        version: "1",
        permissions: ["tabs", "tabs", "tabs"],
      }),
    );
    expect(parsed.ok).toBe(true);
    if (!parsed.ok) return;
    const tabs = analyzeManifest(parsed.manifest).filter((finding) => finding.id === "tabs");
    expect(tabs).toHaveLength(1);
  });
});

describe("example scores", () => {
  it("places the three labelled examples in distinct bands", () => {
    const low = scoreSource(EXAMPLES[0]!.source);
    const medium = scoreSource(EXAMPLES[1]!.source);
    const high = scoreSource(EXAMPLES[2]!.source);
    expect(low.band).toBe("low");
    expect(low.score).toBe(0);
    expect(medium.band).toBe("medium");
    expect(medium.score).toBeGreaterThanOrEqual(25);
    expect(medium.score).toBeLessThanOrEqual(59);
    expect(high.band).toBe("high");
    expect(high.score).toBeGreaterThanOrEqual(80);
    expect(high.findings.some((finding) => finding.id === "debugger")).toBe(true);
  });
});
