import { describe, expect, it } from "vitest";
import { riskBand, scoreFindings, SEVERITY_POINTS } from "../src/lib/score.js";
import type { Finding } from "../src/lib/schemas.js";

function finding(severity: Finding["severity"], id?: string): Finding {
  const key = id ?? severity;
  return { id: key, title: key, severity, field: "permissions", evidence: key, detail: key };
}

describe("scoreFindings", () => {
  it("returns 0 when there are no findings", () => {
    expect(scoreFindings([])).toBe(0);
  });

  it("adds the published weights and caps the score at 100", () => {
    expect(scoreFindings([finding("medium"), finding("high")])).toBe(
      SEVERITY_POINTS.medium + SEVERITY_POINTS.high,
    );
    const many = Array.from({ length: 8 }, (_, index) => finding("critical", `c${index}`));
    expect(scoreFindings(many)).toBe(100);
  });
});

describe("riskBand", () => {
  it("maps scores into low, medium and high bands", () => {
    expect(riskBand(0)).toBe("low");
    expect(riskBand(24)).toBe("low");
    expect(riskBand(25)).toBe("medium");
    expect(riskBand(59)).toBe("medium");
    expect(riskBand(60)).toBe("high");
    expect(riskBand(100)).toBe("high");
  });
});
