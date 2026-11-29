export type ExampleId = "low" | "medium" | "high";

export interface ExampleManifest {
  id: ExampleId;
  title: string;
  blurb: string;
  source: string;
}

export const EXAMPLES: ExampleManifest[] = [
  {
    id: "low",
    title: "Low-risk example",
    blurb: "A theme toggle for one documentation site. storage and activeTab only.",
    source: `{
  "manifest_version": 3,
  "name": "Night Shift for Notes (example)",
  "version": "1.2.0",
  "description": "Example: a low-risk theme toggle for one documentation site. Not a real extension.",
  "action": {
    "default_title": "Toggle night shift",
    "default_popup": "popup.html"
  },
  "permissions": ["storage", "activeTab"],
  "host_permissions": ["https://docs.example.com/*"],
  "content_scripts": [
    {
      "matches": ["https://docs.example.com/*"],
      "css": ["theme.css"]
    }
  ]
}
`,
  },
  {
    id: "medium",
    title: "Medium-risk example",
    blurb: "A mail helper that reads tab URLs, cookies and downloads on one host.",
    source: `{
  "manifest_version": 3,
  "name": "Inbox Helper (example)",
  "version": "2.0.1",
  "description": "Example: a medium-risk helper that reads tab URLs, cookies and downloads on one mail host. Not a real extension.",
  "action": { "default_popup": "popup.html" },
  "permissions": ["tabs", "cookies", "storage", "downloads"],
  "host_permissions": ["https://mail.example.com/*"],
  "content_scripts": [
    {
      "matches": ["https://mail.example.com/*"],
      "js": ["content.js"]
    }
  ]
}
`,
  },
  {
    id: "high",
    title: "Over-privileged example",
    blurb: "Intentionally over-privileged, to show a high score. Do not ship this.",
    source: `{
  "manifest_version": 3,
  "name": "Super Toolbar (example, over-privileged)",
  "version": "0.9.0",
  "description": "Example: an intentionally over-privileged manifest used to show a high score. Do not ship this.",
  "permissions": [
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
    "management",
    "proxy"
  ],
  "host_permissions": ["<all_urls>"],
  "content_scripts": [
    {
      "matches": ["<all_urls>"],
      "js": ["https://cdn.untrusted.example/hook.js", "content.js"]
    }
  ],
  "background": {
    "service_worker": "background.js"
  },
  "content_security_policy": {
    "extension_pages": "script-src 'self' 'unsafe-eval' https://cdn.untrusted.example; object-src 'self'"
  },
  "externally_connectable": {
    "ids": ["*"],
    "matches": ["*://*/*"]
  }
}
`,
  },
];

export function getExample(id: ExampleId): ExampleManifest {
  return EXAMPLES.find((item) => item.id === id) ?? EXAMPLES[0]!;
}
