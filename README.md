# PhishGuard Pro — Chrome Extension

A premium, professional Chrome extension for phishing email detection with real-time threat analysis, risk scoring, and a sleek dark cybersecurity UI.

---

## Features

- **Risk Score (0–100)** — animated gauge with color-coded verdict
- **6 Threat Signal checks** — Sender, Links, Content, Headers, Brand Spoofing, Urgency
- **10 Detection rules** — credentials, URL spoofing, urgency language, threats, impersonation, attachments, and more
- **Clipboard paste & Page extraction** — auto-extracts email from Gmail and Outlook
- **Right-click context menu** — scan any selected text
- **Scan History** — last 20 scans with scores and previews
- **Settings panel** — auto-detect, alerts, sensitivity, history toggle
- **Copy Report** — formatted plaintext report for sharing
- **Dark cybersecurity UI** — IBM Plex Mono + Syne fonts, animated gauge needle, shimmer loader

---

## Installation (Chrome)

1. Open Chrome and go to `chrome://extensions/`
2. Enable **Developer mode** (top right toggle)
3. Click **Load unpacked**
4. Select the `mail-phishing-detector-extension` folder
5. The PhishGuard Pro icon will appear in your toolbar

---

## How to Use

### Manual Scan
1. Click the extension icon
2. Paste email content (or use **Paste clipboard** / **Extract from page**)
3. Click **Scan for Threats**
4. Review the risk score, signals, and findings

### Auto Gmail/Outlook
- With **Auto-detect** enabled in Settings, the extension monitors Gmail and Outlook for opened emails

### Right-click Scan
- Select any email text on a page → Right-click → **Scan with PhishGuard Pro**

---

## File Structure

```
mail-phishing-detector-extension/
├── manifest.json       # Extension config (Manifest V3)
├── popup.html          # Extension popup UI
├── popup.css           # Premium dark UI styles
├── popup.js            # Detection engine + UI logic
├── background.js       # Service worker (context menu)
├── content.js          # Gmail/Outlook auto-extraction
├── icons/              # Extension icons (add your own PNGs)
│   ├── icon16.png
│   ├── icon32.png
│   ├── icon48.png
│   └── icon128.png
└── README.md
```

---

## Icons

Add icon PNG files to an `icons/` folder. You can generate them from any shield/security SVG at sizes 16×16, 32×32, 48×48, and 128×128.

---

## Detection Rules

| Rule | Severity | Weight |
|------|----------|--------|
| Credential request | High | 25 |
| Threats / warnings | High | 22 |
| Suspicious URLs | High | 20 |
| Urgency language | High | 18 |
| Reply-To mismatch | Medium | 15 |
| Prize / reward lure | Medium | 14 |
| Brand impersonation | Medium | 12 |
| Suspicious attachment | Medium | 10 |
| Non-HTTPS links | Low | 6 |
| Generic greeting | Low | 5 |
| Domain lookalikes | Low | 8 |

Score caps at 100. Multiple matches scale sub-linearly to avoid false positives.
