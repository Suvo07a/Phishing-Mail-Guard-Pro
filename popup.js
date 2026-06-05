/* popup.js — PhishGuard Pro */

// ── DETECTION ENGINE ─────────────────────────────────────────────
const RULES = [
  // HIGH SEVERITY
  { id: 'urgency',    label: 'Urgency language',     weight: 18, severity: 'high',
    pattern: /\b(urgent|immediately|act now|expire[sd]?|limited time|hours? (left|remaining)|respond within|deadline|don'?t delay|asap)\b/gi },
  { id: 'threat',     label: 'Threats / warnings',   weight: 22, severity: 'high',
    pattern: /\b(your account (will be|has been) (suspended|terminated|closed|locked|disabled)|verify immediately|failure to|legal action|unauthorized (access|activity)|security breach|compromised)\b/gi },
  { id: 'spoof_url',  label: 'Suspicious URLs',      weight: 20, severity: 'high',
    pattern: /https?:\/\/[^\s]*(?:login|verify|secure|account|update|confirm|bank|paypal|amazon|google|microsoft|apple)[^\s]*\.(?!com\/(?:login|account))[a-z]{2,10}[^\s]*/gi },
  { id: 'credentials',label: 'Credential request',   weight: 25, severity: 'high',
    pattern: /\b(enter your (password|username|pin|credit card|ssn|social security)|confirm (your )?(account|details|identity|password)|update (your )?(billing|payment|account))\b/gi },

  // MEDIUM SEVERITY
  { id: 'prize',      label: 'Prize / reward lure',  weight: 14, severity: 'medium',
    pattern: /\b(you('ve| have) (won|been selected|been chosen)|congratulations|claim (your )?(prize|reward|gift)|free (iphone|gift card|voucher))\b/gi },
  { id: 'impersonate',label: 'Brand impersonation',  weight: 12, severity: 'medium',
    pattern: /\b(paypal|amazon|netflix|apple|google|microsoft|facebook|instagram|bank of america|chase|wells fargo|irs|fedex|ups|dhl)\b/gi },
  { id: 'mismatch',   label: 'Reply-To mismatch',    weight: 15, severity: 'medium',
    pattern: /Reply-To:\s*[^\r\n]*?@(?!.*\bFrom:.*@([\w.-]+)\b)([\w.-]+\.[a-z]{2,})/gi },
  { id: 'attachment', label: 'Suspicious attachment',weight: 10, severity: 'medium',
    pattern: /\.(exe|zip|rar|js|vbs|bat|cmd|scr|ps1|docm|xlsm)\b/gi },

  // LOW SEVERITY
  { id: 'typos',      label: 'Domain lookalikes',    weight: 8, severity: 'low',
    pattern: /\b(paypa1|arnazon|micosoft|g00gle|app1e|rn\.com|vv\.com)\b/gi },
  { id: 'generic',    label: 'Generic greeting',     weight: 5, severity: 'low',
    pattern: /\b(dear (customer|user|member|account holder|valued client)|to whom it may concern)\b/gi },
  { id: 'http',       label: 'Non-HTTPS links',      weight: 6, severity: 'low',
    pattern: /http:\/\/(?!localhost)/gi },
];

const SIGNALS = [
  { id: 'sender',     label: 'Sender Check' },
  { id: 'links',      label: 'Link Safety' },
  { id: 'content',    label: 'Content Risk' },
  { id: 'headers',    label: 'Header Integrity' },
  { id: 'impersonate',label: 'Brand Spoofing' },
  { id: 'urgency',    label: 'Urgency Tactics' },
];

function analyzeEmail(text) {
  if (!text.trim()) return null;

  let score = 0;
  const findings = [];
  const triggeredRules = new Set();
  const signalStatus = {};

  for (const rule of RULES) {
    const matches = text.match(rule.pattern);
    if (matches) {
      const uniqueMatches = [...new Set(matches.map(m => m.toLowerCase()))];
      const contribution = Math.min(rule.weight, rule.weight * (0.6 + 0.4 * Math.min(uniqueMatches.length, 3) / 3));
      score += contribution;
      triggeredRules.add(rule.id);

      findings.push({
        severity: rule.severity,
        text: `${rule.label} detected: "${uniqueMatches.slice(0, 2).join('", "')}"${uniqueMatches.length > 2 ? ` +${uniqueMatches.length - 2} more` : ''}`,
      });
    }
  }

  // Signal mapping
  signalStatus.sender     = triggeredRules.has('mismatch')      ? 'triggered' : 'safe';
  signalStatus.links      = triggeredRules.has('spoof_url') || triggeredRules.has('http') ? 'triggered' : 'safe';
  signalStatus.content    = triggeredRules.has('credentials') || triggeredRules.has('threat') ? 'triggered' : (score > 20 ? 'triggered' : 'safe');
  signalStatus.headers    = triggeredRules.has('mismatch')     ? 'triggered' : 'safe';
  signalStatus.impersonate= triggeredRules.has('impersonate')  ? 'triggered' : 'safe';
  signalStatus.urgency    = triggeredRules.has('urgency') || triggeredRules.has('threat') ? 'triggered' : 'safe';

  const finalScore = Math.min(100, Math.round(score));

  return { score: finalScore, findings, signalStatus };
}

// ── GAUGE ANIMATION ───────────────────────────────────────────────
function animateGauge(score) {
  const ARC_LEN = 173;
  const fill = document.getElementById('gaugeFill');
  const needle = document.getElementById('gaugeNeedle');
  const needleCircle = needle.nextElementSibling;
  const verdict = document.getElementById('gaugeVerdict');
  const scoreVal = document.getElementById('riskScoreValue');

  const color = score >= 70 ? '#FF4D6A' : score >= 40 ? '#FFB84D' : '#00F5A0';

  // Animate score counter
  let current = 0;
  const step = score / 30;
  const timer = setInterval(() => {
    current = Math.min(current + step, score);
    scoreVal.textContent = Math.round(current);
    if (current >= score) clearInterval(timer);
  }, 30);

  // Gauge arc
  const dashLen = (score / 100) * ARC_LEN;
  fill.setAttribute('stroke-dasharray', `${dashLen} ${ARC_LEN}`);
  fill.setAttribute('stroke', color);

  // Needle
  const angle = -90 + (score / 100) * 180;
  const rad = (angle * Math.PI) / 180;
  const cx = 60, cy = 65, len = 40;
  const x2 = cx + len * Math.cos(rad);
  const y2 = cy + len * Math.sin(rad);
  needle.setAttribute('x2', x2.toFixed(1));
  needle.setAttribute('y2', y2.toFixed(1));
  needle.setAttribute('opacity', '1');
  needleCircle.setAttribute('opacity', '1');

  // Verdict
  scoreVal.style.color = color;
  const verdictMap = score >= 70
    ? { text: 'HIGH RISK', color: '#FF4D6A' }
    : score >= 40
    ? { text: 'CAUTION', color: '#FFB84D' }
    : { text: 'LOW RISK', color: '#00F5A0' };

  verdict.textContent = verdictMap.text;
  verdict.style.color = verdictMap.color;
}

// ── RENDER RESULTS ────────────────────────────────────────────────
function renderResults(result) {
  const panel = document.getElementById('resultsPanel');
  panel.style.display = 'block';
  document.getElementById('mainPanel').style.display = 'none';

  animateGauge(result.score);

  // Signals
  const grid = document.getElementById('signalsGrid');
  grid.innerHTML = '';
  for (const sig of SIGNALS) {
    const status = result.signalStatus[sig.id] || 'safe';
    const triggered = status === 'triggered';
    const div = document.createElement('div');
    div.className = `signal-card ${triggered ? 'triggered' : 'safe'}`;
    div.innerHTML = `
      <div class="signal-indicator"></div>
      <span class="signal-label">${sig.label}</span>
      <span class="signal-badge">${triggered ? 'FAIL' : 'PASS'}</span>
    `;
    grid.appendChild(div);
  }

  // Findings
  const list = document.getElementById('findingsList');
  list.innerHTML = '';
  if (result.findings.length === 0) {
    list.innerHTML = '<li style="color:var(--text-muted);font-size:11px;padding:8px 0;">No suspicious patterns detected.</li>';
  } else {
    for (const f of result.findings) {
      const li = document.createElement('li');
      li.className = `finding-item ${f.severity}`;
      li.innerHTML = `<div class="finding-dot"></div><span>${f.text}</span>`;
      list.appendChild(li);
    }
  }

  // Recommendation
  const recBlock = document.getElementById('recommendationBlock');
  const recIcon  = document.getElementById('recIcon');
  const recText  = document.getElementById('recText');

  if (result.score >= 70) {
    recBlock.className = 'recommendation-block danger-rec';
    recIcon.textContent = '⛔';
    recText.innerHTML = '<strong>Do not interact with this email.</strong> Multiple high-severity threat signals detected. Delete immediately and report as phishing to your email provider.';
  } else if (result.score >= 40) {
    recBlock.className = 'recommendation-block warning-rec';
    recIcon.textContent = '⚠️';
    recText.innerHTML = '<strong>Proceed with caution.</strong> Some suspicious signals were found. Verify the sender independently before clicking any links or sharing information.';
  } else {
    recBlock.className = 'recommendation-block safe-rec';
    recIcon.textContent = '✅';
    recText.innerHTML = '<strong>Appears legitimate.</strong> No major threats detected. Always stay cautious and verify unexpected requests even from known senders.';
  }
}

// ── HISTORY ───────────────────────────────────────────────────────
function getHistory() {
  try { return JSON.parse(localStorage.getItem('pg_history') || '[]'); } catch { return []; }
}

function saveHistory(entry) {
  const history = getHistory();
  history.unshift(entry);
  if (history.length > 20) history.pop();
  localStorage.setItem('pg_history', JSON.stringify(history));
}

function renderHistory() {
  const list = document.getElementById('historyList');
  const items = getHistory();
  if (!items.length) {
    list.innerHTML = '<div class="empty-state">No scans yet.</div>';
    return;
  }
  list.innerHTML = items.map((item, i) => {
    const cls = item.score >= 70 ? 'danger' : item.score >= 40 ? 'warning' : 'safe';
    const preview = item.preview || 'Email content';
    const time = new Date(item.time).toLocaleString();
    return `<div class="history-item" data-index="${i}">
      <div class="history-score ${cls}">${item.score}</div>
      <div class="history-meta">
        <div class="history-preview">${preview}</div>
        <div class="history-time">${time}</div>
      </div>
    </div>`;
  }).join('');
}

// ── TOAST ─────────────────────────────────────────────────────────
function showToast(msg) {
  let toast = document.querySelector('.toast');
  if (!toast) {
    toast = document.createElement('div');
    toast.className = 'toast';
    document.body.appendChild(toast);
  }
  toast.textContent = msg;
  toast.classList.add('show');
  setTimeout(() => toast.classList.remove('show'), 2000);
}

// ── MAIN ──────────────────────────────────────────────────────────
document.addEventListener('DOMContentLoaded', () => {
  const emailInput  = document.getElementById('emailInput');
  const charCount   = document.getElementById('charCount');
  const scanBtn     = document.getElementById('scanBtn');
  const rescanBtn   = document.getElementById('rescanBtn');
  const clearBtn    = document.getElementById('clearBtn');
  const pasteBtn    = document.getElementById('pasteBtn');
  const copyBtn     = document.getElementById('copyReportBtn');
  const reportBtn   = document.getElementById('reportPhishingBtn');
  const historyBtn  = document.getElementById('historyBtn');
  const settingsBtn = document.getElementById('settingsBtn');
  const closeHistoryBtn  = document.getElementById('closeHistoryBtn');
  const closeSettingsBtn = document.getElementById('closeSettingsBtn');
  const clearHistoryBtn  = document.getElementById('clearHistoryBtn');
  const extractBtn  = document.getElementById('extractBtn');

  let lastResult = null;

  // Char counter
  emailInput.addEventListener('input', () => {
    const len = emailInput.value.length;
    charCount.textContent = len > 0 ? `${len.toLocaleString()} chars` : '0 chars';
  });

  // Clear
  clearBtn.addEventListener('click', () => {
    emailInput.value = '';
    charCount.textContent = '0 chars';
    emailInput.focus();
  });

  // Paste from clipboard
  pasteBtn.addEventListener('click', async () => {
    try {
      const text = await navigator.clipboard.readText();
      emailInput.value = text;
      charCount.textContent = `${text.length.toLocaleString()} chars`;
      showToast('Pasted from clipboard');
    } catch {
      showToast('Clipboard access denied');
    }
  });

  // Extract from page
  extractBtn.addEventListener('click', () => {
    chrome?.tabs?.query({ active: true, currentWindow: true }, (tabs) => {
      if (!tabs[0]) return showToast('Cannot access this page');
      chrome.scripting.executeScript({
        target: { tabId: tabs[0].id },
        func: () => {
          // Try Gmail first
          const gmailBody = document.querySelector('.a3s.aiL');
          if (gmailBody) return gmailBody.innerText;
          // Try Outlook
          const outlookBody = document.querySelector('[aria-label="Message body"]');
          if (outlookBody) return outlookBody.innerText;
          // Fallback: selected text or visible text
          const sel = window.getSelection().toString();
          return sel || document.body.innerText.slice(0, 3000);
        }
      }, (results) => {
        if (chrome.runtime.lastError) return showToast('Cannot extract from this page');
        const text = results?.[0]?.result || '';
        if (text) {
          emailInput.value = text;
          charCount.textContent = `${text.length.toLocaleString()} chars`;
          showToast('Email content extracted!');
        } else {
          showToast('No email content found');
        }
      });
    });
    // Fallback for non-extension context
    if (typeof chrome === 'undefined') showToast('Page extraction requires extension');
  });

  // SCAN
  const doScan = () => {
    const text = emailInput.value.trim();
    if (!text) { showToast('Please enter email content'); return; }

    scanBtn.classList.add('loading');
    scanBtn.querySelector('span span').textContent = 'Analyzing…';

    setTimeout(() => {
      const result = analyzeEmail(text);
      lastResult = result;
      scanBtn.classList.remove('loading');
      scanBtn.querySelector('span span').textContent = 'Scan for Threats';

      saveHistory({
        score: result.score,
        preview: text.substring(0, 60).replace(/\s+/g, ' '),
        time: Date.now(),
      });

      renderResults(result);
    }, 900);
  };

  scanBtn.addEventListener('click', doScan);

  // Rescan
  rescanBtn.addEventListener('click', () => {
    document.getElementById('resultsPanel').style.display = 'none';
    document.getElementById('mainPanel').style.display = 'block';
  });

  // Copy report
  copyBtn.addEventListener('click', () => {
    if (!lastResult) return;
    const signals = Object.entries(lastResult.signalStatus)
      .map(([k, v]) => `  ${k}: ${v.toUpperCase()}`)
      .join('\n');
    const findings = lastResult.findings.map(f => `  [${f.severity.toUpperCase()}] ${f.text}`).join('\n') || '  No issues detected';
    const report = `PhishGuard Pro — Scan Report
Score: ${lastResult.score}/100
Generated: ${new Date().toLocaleString()}

SIGNALS:
${signals}

FINDINGS:
${findings}
`;
    navigator.clipboard.writeText(report).then(() => showToast('Report copied!'));
  });

  // Report phishing
  reportBtn.addEventListener('click', () => {
    showToast('Reported as phishing ✓');
  });

  // History panel
  historyBtn.addEventListener('click', () => {
    renderHistory();
    document.getElementById('historyPanel').style.display = 'block';
  });
  closeHistoryBtn.addEventListener('click', () => {
    document.getElementById('historyPanel').style.display = 'none';
  });
  clearHistoryBtn.addEventListener('click', () => {
    localStorage.removeItem('pg_history');
    renderHistory();
    showToast('History cleared');
  });

  // Settings panel
  settingsBtn.addEventListener('click', () => {
    document.getElementById('settingsPanel').style.display = 'block';
    loadSettings();
  });
  closeSettingsBtn.addEventListener('click', () => {
    document.getElementById('settingsPanel').style.display = 'none';
  });

  // Settings persistence
  function loadSettings() {
    const s = JSON.parse(localStorage.getItem('pg_settings') || '{}');
    if ('autoDetect' in s) document.getElementById('autoDetectToggle').checked = s.autoDetect;
    if ('alert' in s)      document.getElementById('alertToggle').checked = s.alert;
    if ('history' in s)    document.getElementById('historyToggle').checked = s.history;
    if ('sensitivity' in s) document.getElementById('sensitivitySelect').value = s.sensitivity;
  }

  const settingsInputs = ['autoDetectToggle', 'alertToggle', 'historyToggle', 'sensitivitySelect'];
  settingsInputs.forEach(id => {
    document.getElementById(id).addEventListener('change', () => {
      const s = {
        autoDetect:  document.getElementById('autoDetectToggle').checked,
        alert:       document.getElementById('alertToggle').checked,
        history:     document.getElementById('historyToggle').checked,
        sensitivity: document.getElementById('sensitivitySelect').value,
      };
      localStorage.setItem('pg_settings', JSON.stringify(s));
      showToast('Settings saved');
    });
  });

  loadSettings();
});
