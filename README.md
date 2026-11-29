# Extension Risk Scorer

**Live demo:** https://extension-risk-scorer.vercel.app

Paste a Chrome or Edge `manifest.json` (Manifest V2 or V3) and get a 0–100 risk score. A deterministic rules engine flags risky permissions and patterns, and each finding points to the exact field in the manifest. There is also an optional plain-language explanation.

## How it works

1. **Parse** — the manifest is validated with Zod. Extra fields are kept. Missing `name` or `manifest_version`, and values of the wrong type, are reported as parse notes instead of failing the whole document. Invalid JSON is rejected.
2. **Rules** — the engine looks at `permissions`, `optional_permissions`, `host_permissions`, `optional_host_permissions`, `content_scripts`, `content_security_policy`, `externally_connectable`, `background` and `web_accessible_resources`. It flags patterns such as `<all_urls>` and other broad hosts, `cookies`, `webRequest` / `webRequestBlocking`, `scripting`, `tabs`, `history`, `downloads`, `nativeMessaging`, `debugger`, `clipboardRead`, wildcard `externally_connectable` entries, content scripts that run on all sites, `'unsafe-eval'` in the CSP, and remote-code hints (http(s) script URLs).
3. **Score** — each finding has a severity. Weights add up to a score from 0 to 100: 0–24 is low, 25–59 is medium, 60–100 is high.
4. **Examples** — three clearly labelled sample manifests are built in: a low-risk theme toggle, a medium-risk mail helper, and an intentionally over-privileged toolbar. They are examples, not extensions from a store.
5. **Optional explanation** — `POST /api/explain` can ask Gemini (`gemini-3.5-flash-lite`) to describe the score already on screen. The API key lives only in a Vercel environment variable and is never sent to the browser. Requests are rate-limited and validated with Zod. If the key is missing or the model fails, a local fallback summary is used instead.

Scoring runs entirely in the browser. The API is used only for the optional explanation.

## Tech

- React 19, TypeScript, Vite
- Zod schemas for tolerant manifest parsing and the explanation API
- Vercel serverless function for the optional Gemini path
- Vitest unit tests for rules, scoring, Zod parsing, the API handler with a mocked model, and the local fallback
- GitHub Actions: lint, typecheck, test and build on every push and pull request

```
src/lib/schemas.ts    Zod contracts and tolerant manifest parsing
src/lib/rules.ts      Permission and pattern checks, with field-level evidence
src/lib/score.ts      Severity weights, 0-100 score and risk bands
src/lib/examples.ts   Labelled low, medium and over-privileged samples
src/lib/api.ts        /api/explain handler, rate limit and fallback
```

## Limits

- This reviews the manifest only. It does not unpack a `.crx` or `.zip`, run the extension, or inspect its JavaScript.
- A clean score means none of the watched patterns were present, not that the extension is safe.
- Chrome may ignore some Manifest V2 fields in V3 (and the other way around); the engine still reports what the file asks for.
- Gemini explanations use only the compact score payload and must not be treated as an audit.

## Running it yourself

Requires Node.js 20.9+.

```bash
npm install
npm test
npm run dev
```

The Vite dev server also serves `/api/explain`. To try the live model locally, copy `.env.example` to `.env` and set `GEMINI_API_KEY`. Scoring and the local summary work without it.

## License

[MIT](LICENSE)
