// Outlook task pane. Served by `evidenceshield serve --https` from https://localhost:8766/addin/,
// so calls to the service are same-origin. The email body is untrusted: it is only ever
// written into the page with textContent.
(function () {
  "use strict";
  const COLORS = { high: "#c0392b", medium: "#b9770e", low: "#1e8449" };
  const $ = (id) => document.getElementById(id);
  let lastRequest = null;

  function el(tag, cls, text) {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text != null) e.textContent = String(text);
    return e;
  }

  async function call(path, body) {
    const resp = await fetch(path, body ? {
      method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body),
    } : undefined);
    let data = null;
    try { data = await resp.json(); } catch (_) { /* ignore */ }
    if (!resp.ok) throw new Error((data && data.detail) || ("Service error " + resp.status));
    return data;
  }

  function readEmail() {
    const item = Office.context.mailbox.item;
    return new Promise((resolve, reject) => {
      item.body.getAsync(Office.CoercionType.Text, (res) => {
        if (res.status !== Office.AsyncResultStatus.Succeeded) return reject(new Error(res.error.message));
        const headers = {};
        if (item.subject) headers.Subject = item.subject;
        if (item.from) headers.From = `${item.from.displayName || ""} <${item.from.emailAddress}>`.trim();
        if (item.to && item.to.length) headers.To = item.to.map((r) => r.emailAddress).join(", ");
        if (item.dateTimeCreated) headers.Date = new Date(item.dateTimeCreated).toUTCString();
        resolve({ text: res.value || "", evidence_type: "email", source: "outlook", headers });
      });
    });
  }

  function badge(text, color) {
    const b = el("span", "badge", text);
    b.style.background = color;
    return b;
  }

  function showScan(r) {
    const out = $("out");
    out.replaceChildren();
    const head = el("div");
    head.append(badge(r.risk + " risk", COLORS[r.risk] || "#566573"),
      el("span", "meta", `  score ${Number(r.item_score).toFixed(2)} · ${r.chars} chars`));
    out.append(head);
    const flagged = (r.spans || []).filter((s) => s.level !== "low");
    if (!flagged.length) {
      out.append(el("p", null, "No instruction-like text found. This checks for prompt injection only."));
    } else {
      out.append(el("p", null, `${flagged.length} suspected injected instruction${flagged.length > 1 ? "s" : ""}. ` +
        "An AI assistant (e.g. Copilot) summarising this email may be manipulated by:"));
      for (const s of flagged) {
        const d = el("div", "span " + s.level, s.text);
        d.append(el("div", "meta", `${s.level} · ${Number(s.score).toFixed(2)} · ${s.reason}`));
        out.append(d);
      }
    }
    const deep = el("button", "secondary", "Deep analyse (full pipeline + LLM)");
    deep.addEventListener("click", () => runDeep(deep));
    out.append(deep);
    out.append(el("div", "meta", "SHA-256 " + String(r.sha256).slice(0, 16) + "… · fast scans do not store the email"));
  }

  function showDeep(d) {
    const out = $("out");
    out.replaceChildren();
    if (d.simulated) out.append(el("p", "warn", "Simulated model: restart the service with --model for a real LLM."));
    const head = el("div");
    head.append(badge(d.verdict || d.status, d.verdict === "suspicious" ? COLORS.high : COLORS.low),
      el("span", "meta", `  ${d.category || ""} · confidence ${d.confidence != null ? Number(d.confidence).toFixed(2) : "-"} · ${d.model}`));
    out.append(head);
    if (d.needs_review) out.append(el("p", "err", "Needs human review: " + ((d.notes || []).join("; ") || "verification flagged this result")));
    if (d.summary) out.append(el("p", null, d.summary));
    for (const s of d.embedded_instructions || []) out.append(el("div", "span high", s));
    const rep = el("button", null, "Open investigator report");
    rep.addEventListener("click", () => {
      const url = location.origin + d.report_url;
      if (Office.context.ui && Office.context.ui.openBrowserWindow) Office.context.ui.openBrowserWindow(url);
      else window.open(url, "_blank");
    });
    out.append(rep);
    out.append(el("div", "meta", `integrity ${d.integrity_ok ? "verified" : "FAILED"} · audit head ${String(d.audit_head).slice(0, 12)}…`));
  }

  function showError(msg) {
    $("out").replaceChildren(el("p", "err", msg));
  }

  async function runScan() {
    const btn = $("scan");
    btn.disabled = true;
    try {
      lastRequest = await readEmail();
      if (!lastRequest.text.trim()) return showError("This email has no text body.");
      showScan(await call("/scan", lastRequest));
    } catch (e) {
      showError(e.message);
    } finally {
      btn.disabled = false;
    }
  }

  async function runDeep(btn) {
    btn.disabled = true;
    btn.textContent = "Analysing… (can take a few minutes)";
    try {
      showDeep(await call("/analyse", lastRequest));
    } catch (e) {
      showError(e.message);
    }
  }

  async function health() {
    try {
      const h = await call("/health");
      $("dot").className = "dot ok";
      $("status").textContent = "Local service running";
      $("meta").textContent = `Detector: ${h.detector.ml || "rules only"} · Deep: ${h.deep_model}` + (h.deep_simulated ? " (simulated)" : "");
      return true;
    } catch (e) {
      $("dot").className = "dot bad";
      $("status").textContent = "Service not running";
      $("meta").textContent = "Start it with: evidenceshield serve --https";
      return false;
    }
  }

  Office.onReady(async (info) => {
    $("scan").addEventListener("click", runScan);
    if (info.host !== Office.HostType.Outlook) {
      $("status").textContent = "Open this pane from Outlook.";
      return;
    }
    if (await health()) runScan(); // scan the open email straight away
  });
})();
