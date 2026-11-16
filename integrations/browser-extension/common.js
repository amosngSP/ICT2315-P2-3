// Shared by the popup and the background service worker.
// All calls to the local EvidenceShield service go through here, from extension
// pages only: the service rejects requests that come from ordinary websites.

const ES_DEFAULTS = { serviceUrl: "http://127.0.0.1:8765" };

async function esSettings() {
  const stored = await chrome.storage.sync.get(ES_DEFAULTS);
  return { ...ES_DEFAULTS, ...stored, serviceUrl: String(stored.serviceUrl || ES_DEFAULTS.serviceUrl).replace(/\/+$/, "") };
}

async function esCall(path, body, timeoutMs) {
  const { serviceUrl } = await esSettings();
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs || 15000);
  let resp;
  try {
    resp = await fetch(serviceUrl + path, {
      method: body ? "POST" : "GET",
      headers: body ? { "Content-Type": "application/json" } : undefined,
      body: body ? JSON.stringify(body) : undefined,
      signal: ctrl.signal,
    });
  } catch (err) {
    const why = err && err.name === "AbortError" ? "timed out" : "is not reachable";
    throw new Error(`EvidenceShield service at ${serviceUrl} ${why}. Start it with: evidenceshield serve`);
  } finally {
    clearTimeout(timer);
  }
  let data = null;
  try { data = await resp.json(); } catch (_) { /* non-JSON error page */ }
  if (!resp.ok) {
    const detail = data && data.detail ? (typeof data.detail === "string" ? data.detail : JSON.stringify(data.detail)) : resp.statusText;
    throw new Error(`Service error ${resp.status}: ${detail}`);
  }
  return data;
}

function esHealth() { return esCall("/health", null, 4000); }
function esScan(req) { return esCall("/scan", req, 30000); }
// Deep analysis runs the LLM; on a laptop CPU that can take a few minutes.
function esAnalyse(req) { return esCall("/analyse", req, 10 * 60 * 1000); }

// Download the plain-text export of a Google Doc / Slides / Sheet (the open tab's file).
// Runs in the background with the user's Google cookies; it only reads, never edits.
async function esGoogleExport(x) {
  const base = `https://docs.google.com/${x.gdocType}/d/${x.gdocId}`;
  const url = x.gdocType === "document" ? `${base}/export?format=txt`
    : x.gdocType === "presentation" ? `${base}/export/txt`
    : `${base}/export?format=csv${x.gid ? "&gid=" + x.gid : ""}`;
  let resp;
  try {
    resp = await fetch(url, { credentials: "include" });
  } catch (err) {
    throw new Error("Could not download this Google file's text: " + err.message);
  }
  const type = resp.headers.get("content-type") || "";
  if (!resp.ok || type.includes("text/html")) {
    throw new Error(`Google did not return this file's text (HTTP ${resp.status}). You need view access, and the owner ` +
      "may have turned off downloading for viewers. Workaround: File > Download > Plain text, then open that file in the browser and scan it.");
  }
  return (await resp.text()).replace(/^\uFEFF/, "").slice(0, 1500000);
}

// Turn what page.js extracted into a service request.
function esRequestFrom(extracted, useSelection) {
  const text = useSelection && extracted.selection ? extracted.selection : extracted.text;
  const isMail = extracted.kind === "gmail" || extracted.kind === "outlook-web";
  return {
    text,
    evidence_type: isMail && !(useSelection && extracted.selection) ? "email" : "document",
    source: "browser:" + (useSelection && extracted.selection ? "selection" : extracted.kind === "gdocs" ? "google-" + extracted.gdocType : extracted.kind),
    filename: extracted.kind === "gdocs" ? (extracted.title || "google-file").replace(/[^\w .-]+/g, "_").slice(0, 80) + (extracted.gdocType === "spreadsheets" ? ".csv" : ".txt") : undefined,
    headers: isMail ? extracted.headers || {} : {},
    hidden_text: useSelection && extracted.selection ? [] : extracted.hidden || [],
  };
}
