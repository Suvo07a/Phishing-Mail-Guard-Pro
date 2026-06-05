// background.js — PhishGuard Pro service worker

chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.create({
    id: 'scan-selection',
    title: 'Scan with PhishGuard Pro',
    contexts: ['selection'],
  });
});

chrome.contextMenus.onClicked.addListener((info, tab) => {
  if (info.menuItemId === 'scan-selection' && info.selectionText) {
    chrome.storage.session.set({ pendingScan: info.selectionText });
    chrome.action.openPopup?.();
  }
});
