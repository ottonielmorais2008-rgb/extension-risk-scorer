import { useMemo, useState } from "react";
import { EXAMPLES, getExample, type ExampleId } from "./lib/examples";
import { scoreManifest } from "./lib/rules";
import { parseManifestJson, type ExplainSuccess, type Finding, type ScoreReport, type Severity } from "./lib/schemas";

const SOURCE_URL = "https://github.com/ottonielmorais2008-rgb/extension-risk-scorer";
const DEFAULT_EXAMPLE: ExampleId = "high";

function analyze(source: string): { report: ScoreReport | null; error: string | null } {
  const parsed = parseManifestJson(source);
  if (!parsed.ok) return { report: null, error: parsed.error };
  return { report: scoreManifest(parsed.manifest, parsed.issues), error: null };
}

function severityCounts(findings: Finding[]): Record<Severity, number> {
  return findings.reduce(
    (counts, finding) => {
      counts[finding.severity] += 1;
      return counts;
    },
    { critical: 0, high: 0, medium: 0, low: 0 },
  );
}

export function App() {
  const initial = getExample(DEFAULT_EXAMPLE);
  const [exampleId, setExampleId] = useState<ExampleId | null>(DEFAULT_EXAMPLE);
  const [source, setSource] = useState(initial.source);
  const [report, setReport] = useState<ScoreReport | null>(() => analyze(initial.source).report);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [explanation, setExplanation] = useState<ExplainSuccess | null>(null);

  const counts = useMemo(() => severityCounts(report?.findings ?? []), [report]);

  function loadExample(id: ExampleId) {
    const example = getExample(id);
    const next = analyze(example.source);
    setExampleId(id);
    setSource(example.source);
    setReport(next.report);
    setError(next.error);
    setExplanation(null);
  }

  function runScore() {
    const next = analyze(source);
    const current = exampleId ? getExample(exampleId).source : null;
    setExampleId(current && current === source ? exampleId : null);
    setReport(next.report);
    setError(next.error);
    setExplanation(null);
  }

  async function explain() {
    if (!report) return;
    setBusy(true);
    setError(null);
    try {
      const response = await fetch("/api/explain", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name: report.name,
          manifest_version: report.manifest_version,
          score: report.score,
          band: report.band,
          findings: report.findings.map((finding) => ({
            id: finding.id,
            title: finding.title,
            severity: finding.severity,
            evidence: finding.evidence,
            detail: finding.detail,
          })),
          issues: report.issues,
        }),
      });
      const body = (await response.json()) as ExplainSuccess & { error?: string };
      if (!response.ok) {
        setError(body.error ?? "The explanation could not be completed.");
        return;
      }
      setExplanation(body);
    } catch {
      setError("The explanation service is unavailable right now.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <main className="page">
      <header className="hero">
        <div className="brand">
          <div className="logo" aria-hidden="true">
            ER
          </div>
          <div>
            <h1>Extension Risk Scorer</h1>
            <p className="tagline">
              Paste a browser extension manifest.json. A rules engine flags risky permissions and patterns, then
              scores them from 0 to 100 with evidence from the exact field.
            </p>
          </div>
        </div>
        <div className="badges">
          <span className="badge">React + Zod</span>
          <span className="badge">Gemini optional</span>
          <a className="badge link" href={SOURCE_URL} target="_blank" rel="noreferrer">
            Source
          </a>
        </div>
      </header>

      <section className="panel form">
        <p className="muted small intro">
          The three buttons below load clearly labelled example manifests. They are not real extensions from the store.
        </p>
        <div className="chips" aria-label="Example manifests">
          {EXAMPLES.map((example) => (
            <button
              key={example.id}
              type="button"
              className={exampleId === example.id ? "chip active" : "chip"}
              onClick={() => loadExample(example.id)}
            >
              {example.title}
            </button>
          ))}
        </div>
        <label>
          manifest.json
          <textarea
            value={source}
            onChange={(event) => {
              setSource(event.target.value);
              setExampleId(null);
            }}
            spellCheck={false}
          />
        </label>
        <div className="form-row">
          <p className="muted small">{exampleId ? getExample(exampleId).blurb : "Scoring runs in the browser. No file is uploaded."}</p>
          <div className="actions">
            <button type="button" className="primary" onClick={runScore}>
              Score manifest
            </button>
            <button type="button" disabled={busy || !report} onClick={() => void explain()}>
              {busy ? "Explaining…" : "Explain in plain language"}
            </button>
          </div>
        </div>
        {error ? <p className="banner error">{error}</p> : null}
        {explanation?.notice ? <p className="banner">{explanation.notice}</p> : null}
      </section>

      {report ? (
        <div className="layout">
          <section className="panel score-panel">
            <div className="panel-head">
              <h2>{report.name ?? "Scored manifest"}</h2>
              {report.manifest_version ? (
                <span className="muted small">Manifest V{report.manifest_version}</span>
              ) : null}
            </div>
            <div className={`score-card band-${report.band}`}>
              <div className="score-number" aria-label={`Risk score ${report.score} out of 100`}>
                {report.score}
              </div>
              <div>
                <p className="score-label">{report.band} risk</p>
                <p className="muted small">0 is quiet, 100 is an over-privileged manifest.</p>
              </div>
            </div>
            <div className="counts">
              <span className="badge sev-critical">{counts.critical} critical</span>
              <span className="badge sev-high">{counts.high} high</span>
              <span className="badge sev-medium">{counts.medium} medium</span>
              <span className="badge sev-low">{counts.low} low</span>
            </div>
            {explanation ? <p className="explanation">{explanation.summary}</p> : null}
            {report.issues.length > 0 ? (
              <div className="issues">
                <h3>Parse notes</h3>
                <ul>
                  {report.issues.map((issue, index) => (
                    <li key={`${issue.path}-${index}`}>
                      {issue.path ? <code>{issue.path}</code> : null} {issue.message}
                    </li>
                  ))}
                </ul>
              </div>
            ) : null}
          </section>

          <section className="panel">
            <div className="panel-head">
              <h2>Findings</h2>
              <span className="muted small">
                {report.findings.length === 0
                  ? "None"
                  : `${report.findings.length} flagged field${report.findings.length === 1 ? "" : "s"}`}
              </span>
            </div>
            {report.findings.length === 0 ? (
              <p className="muted">The rules engine did not flag any of the watched permissions or patterns.</p>
            ) : (
              <ul className="findings">
                {report.findings.map((finding, index) => (
                  <li key={`${finding.id}-${finding.field}-${index}`} className={`finding sev-${finding.severity}`}>
                    <div className={`meta sev-${finding.severity}`}>
                      <span>{finding.severity}</span>
                      <span>{finding.field}</span>
                    </div>
                    <h3>{finding.title}</h3>
                    <p>{finding.detail}</p>
                    <pre className="evidence">{finding.evidence}</pre>
                  </li>
                ))}
              </ul>
            )}
          </section>
        </div>
      ) : null}

      <section className="fineprint">
        <p>
          Scoring is deterministic and runs in the browser. The optional explanation calls Gemini (
          <code>gemini-3.5-flash-lite</code>) from a serverless function; the API key never ships to the browser. If
          the key is missing or the model fails, a local summary is used instead.
        </p>
        <p>
          This is an educational review of the manifest only. It does not unpack the extension, run the scripts, or
          replace a full security assessment.
        </p>
      </section>
    </main>
  );
}
