// Background service worker: context menu, scanning, deep analysis.
importScripts("common.js");

chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.removeAll(() => {
    chrome.contextMenus.create({ id: "es-scan-selection", title: "Scan selected text with EvidenceShield", contexts: ["selection"] });
    chrome.contextMenus.create({ id: "es-scan-page", title: "Scan this email / page with EvidenceShield", contexts: ["page"] });
  });
});

async function inTab(tabId, func, ...args) {
  const [res] = await chrome.scripting.executeScript({ target: { tabId }, func, args });
  return res ? res.result : undefined;
}

async function ensurePageScript(tabId) {
  await chrome.scripting.executeScript({ target: { tabId }, files: ["page.js"] });
}

async function scanTab(tabId, useSelection, selectionText) {
  await ensurePageScript(tabId);
  await inTab(tabId, (m) => window.__evidenceShield.showBusy(m), "Scanning…");
  const extracted = await inTab(tabId, () => window.__evidenceShield.extract());
  if (selectionText) extracted.selection = selectionText;
  if (extracted.kind === "gdocs") {
    try {
      extracted.text = await esGoogleExport(extracted);
    } catch (err) {
      await inTab(tabId, (m) => window.__evidenceShield.showError(m), err.message);
      return;
    }
  }
  const req = esRequestFrom(extracted, useSelection);
  if (!req.text || !req.text.trim()) {
    await inTab(tabId, (m) => window.__evidenceShield.showError(m), "Nothing to scan: no text found on this page.");
    return;
  }
  await chrome.storage.session.set({ ["req:" + tabId]: req });
  try {
    const result = await esScan(req);
    await inTab(tabId, (r) => window.__evidenceShield.showScan(r), result);
    setBadge(tabId, result.risk);
  } catch (err) {
    await inTab(tabId, (m) => window.__evidenceShield.showError(m), err.message);
  }
}

async function deepTab(tabId) {
  const key = "req:" + tabId;
  const req = (await chrome.storage.session.get(key))[key];
  if (!req) {
    await inTab(tabId, (m) => window.__evidenceShield.showError(m), "Scan the page first, then run Deep analyse.");
    return;
  }
  try {
    const result = await esAnalyse(req);
    await inTab(tabId, (d) => window.__evidenceShield.showDeep(d), result);
  } catch (err) {
    await inTab(tabId, (m) => window.__evidenceShield.showError(m), err.message);
  }
}

function setBadge(tabId, risk) {
  const text = risk === "high" ? "!" : risk === "medium" ? "?" : "";
  const color = risk === "high" ? "#c0392b" : "#b9770e";
  chrome.action.setBadgeText({ tabId, text });
  if (text) chrome.action.setBadgeBackgroundColor({ tabId, color });
}

chrome.contextMenus.onClicked.addListener((info, tab) => {
  if (!tab || tab.id == null) return;
  const useSelection = info.menuItemId === "es-scan-selection";
  scanTab(tab.id, useSelection, useSelection ? info.selectionText : "").catch((e) => console.warn("EvidenceShield:", e));
});

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (!msg || typeof msg.type !== "string") return;
  const tabId = msg.tabId != null ? msg.tabId : sender.tab && sender.tab.id;
  if (msg.type === "es-scan" && tabId != null) {
    scanTab(tabId, !!msg.useSelection).then(() => sendResponse({ ok: true }), (e) => sendResponse({ ok: false, error: e.message }));
    return true;
  }
  if (msg.type === "es-deep" && tabId != null) {
    deepTab(tabId);
  } else if (msg.type === "es-open-report" && typeof msg.url === "string" &&
             /^https?:\/\/(localhost|127\.0\.0\.1)(:\d+)?\//.test(msg.url)) {
    chrome.tabs.create({ url: msg.url }); // a case in the local dashboard
  } else if (msg.type === "es-open-report" && typeof msg.path === "string" && msg.path.startsWith("/reports/")) {
    esSettings().then(({ serviceUrl }) => chrome.tabs.create({ url: serviceUrl + msg.path }));
  }
});
