import type { Finding, RiskBand, Severity } from "./schemas.js";

export const SEVERITY_POINTS: Record<Severity, number> = {
  critical: 34,
  high: 18,
  medium: 8,
  low: 4,
};

export function scoreFindings(findings: Finding[]): number {
  const raw = findings.reduce((sum, finding) => sum + SEVERITY_POINTS[finding.severity], 0);
  return Math.min(100, raw);
}

export function riskBand(score: number): RiskBand {
  if (score <= 24) return "low";
  if (score <= 59) return "medium";
  return "high";
}

export const SEVERITY_RANK: Record<Severity, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
};

export function sortFindings(findings: Finding[]): Finding[] {
  return [...findings].sort((a, b) => {
    const severity = SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity];
    if (severity !== 0) return severity;
    return a.title.localeCompare(b.title) || a.field.localeCompare(b.field);
  });
}
