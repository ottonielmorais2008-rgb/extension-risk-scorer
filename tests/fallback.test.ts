import { describe, expect, it } from "vitest";
import { fallbackSummary } from "../src/lib/fallback.js";

describe("fallbackSummary", () => {
  it("mentions a clean score when there are no findings", () => {
    const text = fallbackSummary({ name: "Night Shift for Notes (example)", score: 0, band: "low", findings: [] });
    expect(text).toMatch(/Night Shift for Notes/);
    expect(text).toMatch(/0\/100/);
    expect(text).toMatch(/did not flag/i);
  });

  it("lists the highest-priority flags for a scored manifest", () => {
    const text = fallbackSummary({
      name: "Super Toolbar (example, over-privileged)",
      score: 100,
      band: "high",
      findings: [
        { id: "debugger", title: "Debugger access", severity: "critical", evidence: 'permissions: "debugger"' },
        { id: "proxy", title: "Proxy control", severity: "critical", evidence: 'permissions: "proxy"' },
        { id: "cookies", title: "Cookie access", severity: "high", evidence: 'permissions: "cookies"' },
      ],
    });
    expect(text).toMatch(/100\/100/);
    expect(text).toMatch(/high risk/);
    expect(text).toMatch(/debugger access/);
    expect(text).toMatch(/proxy control/);
  });
});
