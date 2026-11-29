import { scoreFindings, riskBand, sortFindings } from "./score.js";
import type { Finding, Manifest, ParseIssue, ScoreReport, Severity } from "./schemas.js";

interface PermissionRule {
  id: string;
  title: string;
  severity: Severity;
  detail: string;
}

const PERMISSION_RULES: Record<string, PermissionRule> = {
  debugger: {
    id: "debugger",
    title: "Debugger access",
    severity: "critical",
    detail: "The debugger permission can attach to other tabs, intercept traffic and run arbitrary code.",
  },
  proxy: {
    id: "proxy",
    title: "Proxy control",
    severity: "critical",
    detail: "The proxy permission can redirect or intercept all browser traffic.",
  },
  cookies: {
    id: "cookies",
    title: "Cookie access",
    severity: "high",
    detail: "Cookie access can read session tokens for any host the extension can reach.",
  },
  history: {
    id: "history",
    title: "Browsing history",
    severity: "high",
    detail: "The history permission can read or delete the user's browsing history.",
  },
  webRequest: {
    id: "webRequest",
    title: "webRequest access",
    severity: "high",
    detail: "webRequest can observe or modify network requests from the browser.",
  },
  webRequestBlocking: {
    id: "webRequestBlocking",
    title: "Blocking webRequest",
    severity: "high",
    detail: "webRequestBlocking can delay or change requests before they complete.",
  },
  webRequestAuthProvider: {
    id: "webRequestAuthProvider",
    title: "webRequest auth provider",
    severity: "high",
    detail: "This permission can supply credentials for network authentication prompts.",
  },
  scripting: {
    id: "scripting",
    title: "Script injection",
    severity: "high",
    detail: "The scripting permission can inject JavaScript into pages the extension can access.",
  },
  nativeMessaging: {
    id: "nativeMessaging",
    title: "Native messaging",
    severity: "high",
    detail: "Native messaging can talk to an application installed on the computer.",
  },
  management: {
    id: "management",
    title: "Extension management",
    severity: "high",
    detail: "The management permission can list, disable or uninstall other extensions.",
  },
  privacy: {
    id: "privacy",
    title: "Privacy settings",
    severity: "high",
    detail: "The privacy permission can change browser privacy settings.",
  },
  browsingData: {
    id: "browsingData",
    title: "Browsing data",
    severity: "high",
    detail: "This permission can clear cookies, cache and other browsing data.",
  },
  desktopCapture: {
    id: "desktopCapture",
    title: "Desktop capture",
    severity: "high",
    detail: "Desktop capture can record the screen or application windows.",
  },
  tabCapture: {
    id: "tabCapture",
    title: "Tab capture",
    severity: "high",
    detail: "Tab capture can record the contents of a tab.",
  },
  clipboardRead: {
    id: "clipboardRead",
    title: "Clipboard read",
    severity: "medium",
    detail: "clipboardRead can read whatever the user copies, including passwords and tokens.",
  },
  downloads: {
    id: "downloads",
    title: "Downloads access",
    severity: "medium",
    detail: "The downloads permission can start downloads and see the user's download history.",
  },
  tabs: {
    id: "tabs",
    title: "Tabs access",
    severity: "medium",
    detail: "The tabs permission can read URLs and titles of open tabs.",
  },
  webNavigation: {
    id: "webNavigation",
    title: "Navigation tracking",
    severity: "medium",
    detail: "webNavigation can observe the pages the user visits as they load.",
  },
  bookmarks: {
    id: "bookmarks",
    title: "Bookmarks access",
    severity: "medium",
    detail: "The bookmarks permission can read or change the user's bookmarks.",
  },
  geolocation: {
    id: "geolocation",
    title: "Geolocation",
    severity: "medium",
    detail: "The geolocation permission can read the user's location.",
  },
  identity: {
    id: "identity",
    title: "Identity / OAuth",
    severity: "medium",
    detail: "The identity permission can start OAuth flows and read account profile data.",
  },
  pageCapture: {
    id: "pageCapture",
    title: "Page capture",
    severity: "medium",
    detail: "pageCapture can save a complete copy of a page, including its content.",
  },
  declarativeNetRequest: {
    id: "declarativeNetRequest",
    title: "Declarative net request",
    severity: "medium",
    detail: "declarativeNetRequest can install rules that block or redirect requests.",
  },
  declarativeNetRequestWithHostAccess: {
    id: "declarativeNetRequestWithHostAccess",
    title: "Declarative net request with host access",
    severity: "medium",
    detail: "This permission can modify requests for hosts the extension can access.",
  },
  camera: {
    id: "camera",
    title: "Camera access",
    severity: "medium",
    detail: "The camera permission can capture video from the user's camera.",
  },
  videoCapture: {
    id: "videoCapture",
    title: "Video capture",
    severity: "medium",
    detail: "videoCapture can record from the camera.",
  },
  audioCapture: {
    id: "audioCapture",
    title: "Microphone access",
    severity: "medium",
    detail: "audioCapture can record from the microphone.",
  },
};

const BROAD_HOSTS = new Set([
  "<all_urls>",
  "*://*/*",
  "*://*",
  "*://*:*/*",
  "http://*/*",
  "https://*/*",
  "ftp://*/*",
  "http://*",
  "https://*",
  "*://*/*/*",
]);

export function isBroadHost(pattern: string): boolean {
  const value = pattern.trim();
  if (BROAD_HOSTS.has(value)) return true;
  return /^(?:\*|https?|ftp):\/\/\*(?::\*?)?\/\*$/.test(value);
}

export function isFileHost(pattern: string): boolean {
  return /^file:\/\//i.test(pattern.trim());
}

export function isRemoteUrl(value: string): boolean {
  return /^https?:\/\//i.test(value.trim());
}

function evidence(field: string, value: string): string {
  return `${field}: ${JSON.stringify(value)}`;
}

function pushUnique(findings: Finding[], finding: Finding): void {
  if (findings.some((item) => item.id === finding.id && item.field === finding.field && item.evidence === finding.evidence)) {
    return;
  }
  findings.push(finding);
}

function inspectPermissionList(findings: Finding[], field: string, values: string[], optional: boolean): void {
  const seen = new Set<string>();
  for (const value of values) {
    if (seen.has(value)) continue;
    seen.add(value);
    if (isBroadHost(value)) {
      pushUnique(findings, {
        id: optional ? "optional-broad-hosts" : "broad-hosts",
        title: optional ? "Optional broad host access" : "Broad host access",
        severity: "high",
        field,
        evidence: evidence(field, value),
        detail: `${value} lets the extension touch every http(s) site the user visits.`,
      });
      continue;
    }
    if (isFileHost(value)) {
      pushUnique(findings, {
        id: "file-scheme",
        title: "Local file access",
        severity: "high",
        field,
        evidence: evidence(field, value),
        detail: "A file:// host permission can read local files the user opens in the browser.",
      });
      continue;
    }
    const rule = PERMISSION_RULES[value];
    if (!rule) continue;
    pushUnique(findings, {
      id: optional ? `optional-${rule.id}` : rule.id,
      title: optional ? `Optional ${rule.title.toLowerCase()}` : rule.title,
      severity: rule.severity,
      field,
      evidence: evidence(field, value),
      detail: optional ? `Requested as an optional permission. ${rule.detail}` : rule.detail,
    });
  }
}

function inspectHostList(findings: Finding[], field: string, values: string[], optional: boolean): void {
  const seen = new Set<string>();
  for (const value of values) {
    if (seen.has(value)) continue;
    seen.add(value);
    if (isBroadHost(value)) {
      pushUnique(findings, {
        id: optional ? "optional-broad-hosts" : "broad-hosts",
        title: optional ? "Optional broad host access" : "Broad host access",
        severity: "high",
        field,
        evidence: evidence(field, value),
        detail: `${value} grants access to every http(s) site.`,
      });
    } else if (isFileHost(value)) {
      pushUnique(findings, {
        id: "file-scheme",
        title: "Local file access",
        severity: "high",
        field,
        evidence: evidence(field, value),
        detail: "A file:// host permission can read local files the user opens in the browser.",
      });
    }
  }
}

function cspText(csp: Manifest["content_security_policy"]): Array<{ field: string; value: string }> {
  if (!csp) return [];
  if (typeof csp === "string") return [{ field: "content_security_policy", value: csp }];
  const rows: Array<{ field: string; value: string }> = [];
  if (csp.extension_pages) {
    rows.push({ field: "content_security_policy.extension_pages", value: csp.extension_pages });
  }
  if (csp.sandbox) rows.push({ field: "content_security_policy.sandbox", value: csp.sandbox });
  return rows;
}

function inspectCsp(findings: Finding[], manifest: Manifest): void {
  for (const { field, value } of cspText(manifest.content_security_policy)) {
    if (/unsafe-eval/i.test(value)) {
      pushUnique(findings, {
        id: "unsafe-eval",
        title: "Unsafe CSP (unsafe-eval)",
        severity: "high",
        field,
        evidence: evidence(field, value),
        detail: "'unsafe-eval' allows the extension to run dynamically compiled JavaScript.",
      });
    }
    if (/https?:/i.test(value) || /script-src[^;]*\s(?:\*|https:|http:)/i.test(value)) {
      pushUnique(findings, {
        id: "csp-remote-script",
        title: "CSP allows remote script",
        severity: "high",
        field,
        evidence: evidence(field, value),
        detail: "A content security policy that lists a remote host can load script from outside the package.",
      });
    }
  }
}

function inspectExternallyConnectable(findings: Finding[], manifest: Manifest): void {
  const ext = manifest.externally_connectable;
  if (!ext) return;
  if (ext.ids?.some((id) => id.trim() === "*")) {
    pushUnique(findings, {
      id: "externally-connectable-ids",
      title: "Externally connectable wildcard IDs",
      severity: "high",
      field: "externally_connectable.ids",
      evidence: evidence("externally_connectable.ids", "*"),
      detail: 'ids: ["*"] lets any other extension send messages to this one.',
    });
  }
  for (const pattern of ext.matches ?? []) {
    if (isBroadHost(pattern)) {
      pushUnique(findings, {
        id: "externally-connectable-matches",
        title: "Externally connectable wildcard hosts",
        severity: "high",
        field: "externally_connectable.matches",
        evidence: evidence("externally_connectable.matches", pattern),
        detail: "A wildcard match lets websites on any host message this extension.",
      });
    }
  }
}

function inspectRemoteCode(findings: Finding[], manifest: Manifest): void {
  manifest.content_scripts.forEach((script, index) => {
    if (script.matches.some(isBroadHost)) {
      const value = script.matches.find(isBroadHost) ?? script.matches[0]!;
      pushUnique(findings, {
        id: "content-scripts-all-sites",
        title: "Content scripts on all sites",
        severity: "high",
        field: `content_scripts[${index}].matches`,
        evidence: evidence(`content_scripts[${index}].matches`, value),
        detail: "A content script that matches every site can run on any page the user opens.",
      });
    }
    for (const src of script.js) {
      if (isRemoteUrl(src)) {
        pushUnique(findings, {
          id: "remote-code",
          title: "Remote code hint in content scripts",
          severity: "critical",
          field: `content_scripts[${index}].js`,
          evidence: evidence(`content_scripts[${index}].js`, src),
          detail: "Chrome rejects remote scripts in the package, but a URL here is a strong sign of an unsafe design.",
        });
      }
    }
  });

  const scripts = manifest.background?.scripts ?? [];
  scripts.forEach((src) => {
    if (isRemoteUrl(src)) {
      pushUnique(findings, {
        id: "remote-code",
        title: "Remote code hint in background scripts",
        severity: "critical",
        field: "background.scripts",
        evidence: evidence("background.scripts", src),
        detail: "A remote background script would load code that is not in the extension package.",
      });
    }
  });
  const worker = manifest.background?.service_worker;
  if (worker && isRemoteUrl(worker)) {
    pushUnique(findings, {
      id: "remote-code",
      title: "Remote code hint in the service worker",
      severity: "critical",
      field: "background.service_worker",
      evidence: evidence("background.service_worker", worker),
      detail: "A remote service worker would load code that is not in the extension package.",
    });
  }
}

function inspectWebAccessible(findings: Finding[], manifest: Manifest): void {
  const resources = manifest.web_accessible_resources;
  if (resources == null) return;
  const blob = JSON.stringify(resources);
  if (!blob) return;
  const broad =
    (Array.isArray(resources) && resources.some((item) => item === "*" || (typeof item === "string" && isBroadHost(item)))) ||
    /"<all_urls>"|"\*\/\/\*\/\*"|matches"\s*:\s*\[[^\]]*"\*"/.test(blob);
  if (broad || /"matches"\s*:\s*\[[^\]]*(<all_urls>|\*\/\/\*\/\*)/.test(blob)) {
    pushUnique(findings, {
      id: "web-accessible-broad",
      title: "Broad web-accessible resources",
      severity: "medium",
      field: "web_accessible_resources",
      evidence: "web_accessible_resources includes a wildcard or all-sites match",
      detail: "Broad web-accessible resources can be fetched by any page and are often used in attacks against the extension.",
    });
  }
}

export function analyzeManifest(manifest: Manifest): Finding[] {
  const findings: Finding[] = [];
  inspectPermissionList(findings, "permissions", manifest.permissions, false);
  inspectPermissionList(findings, "optional_permissions", manifest.optional_permissions, true);
  inspectHostList(findings, "host_permissions", manifest.host_permissions, false);
  inspectHostList(findings, "optional_host_permissions", manifest.optional_host_permissions, true);
  inspectCsp(findings, manifest);
  inspectExternallyConnectable(findings, manifest);
  inspectRemoteCode(findings, manifest);
  inspectWebAccessible(findings, manifest);
  return sortFindings(findings);
}

export function scoreManifest(manifest: Manifest, issues: ParseIssue[] = []): ScoreReport {
  const findings = analyzeManifest(manifest);
  const score = scoreFindings(findings);
  return {
    name: manifest.name,
    manifest_version: manifest.manifest_version,
    score,
    band: riskBand(score),
    findings,
    issues,
  };
}
