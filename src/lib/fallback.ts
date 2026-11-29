import type { ExplainRequest } from "./schemas.js";

function listTitles(findings: Array<{ title: string }>, limit = 3): string {
  const titles = findings.slice(0, limit).map((finding) => finding.title.toLowerCase());
  if (titles.length === 0) return "";
  if (titles.length === 1) return titles[0]!;
  if (titles.length === 2) return `${titles[0]} and ${titles[1]}`;
  return `${titles[0]}, ${titles[1]} and ${titles[2]}`;
}

export function fallbackSummary(input: ExplainRequest): string {
  const label = input.name?.trim() ? `"${input.name.trim()}"` : "This manifest";
  if (input.findings.length === 0) {
    return `${label} scored ${input.score}/100 (${input.band} risk). The rules engine did not flag any of the watched permissions or patterns. This is not a complete review of the extension's code.`;
  }
  const top = listTitles(input.findings);
  const counted = input.findings.length === 1 ? "1 finding" : `${input.findings.length} findings`;
  return `${label} scored ${input.score}/100, which is ${input.band} risk, from ${counted}. The highest-priority flags include ${top}. Each finding is tied to an exact field in the manifest. This is a rules-based review, not a full audit of the extension's code.`;
}
