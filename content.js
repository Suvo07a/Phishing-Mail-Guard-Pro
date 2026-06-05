// content.js — PhishGuard Pro
// Observes Gmail/Outlook for opened emails and can report to extension

(function () {
  const isGmail   = location.hostname === 'mail.google.com';
  const isOutlook = location.hostname.includes('outlook');
  if (!isGmail && !isOutlook) return;

  let lastNotified = '';

  function getEmailText() {
    if (isGmail) {
      const body = document.querySelector('.a3s.aiL');
      return body ? body.innerText : '';
    }
    if (isOutlook) {
      const body = document.querySelector('[aria-label="Message body"]');
      return body ? body.innerText : '';
    }
    return '';
  }

  function checkSettings(cb) {
    chrome.storage.local.get('pg_settings', (res) => {
      const s = res.pg_settings || {};
      cb(s.autoDetect !== false, s.alert !== false, s.sensitivity || 'medium');
    });
  }

  const observer = new MutationObserver(() => {
    const text = getEmailText();
    if (!text || text === lastNotified) return;
    lastNotified = text;

    checkSettings((autoDetect, alert) => {
      if (!autoDetect) return;
      chrome.runtime.sendMessage({ type: 'EMAIL_OPENED', text });
    });
  });

  observer.observe(document.body, { childList: true, subtree: true });
})();
