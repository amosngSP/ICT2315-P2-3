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

  // ---------------------------------------------------------------- reading the email
  // The plain-text body Outlook gives add-ins only has what is displayed. Instructions hidden
  // with display:none, white-on-white or tiny text are still read by AI assistants, so the
  // pane asks for the HTML, takes all of its text and lists the hidden parts separately.
  // DOMParser builds an inert document: nothing in the email's HTML runs or loads.
  const SKIP = new Set(["SCRIPT", "STYLE", "NOSCRIPT", "TEMPLATE", "SVG", "HEAD", "TITLE", "META"]);
  const BLOCK = /^(P|DIV|LI|TR|H[1-6]|TABLE|BLOCKQUOTE|SECTION|ARTICLE|HEADER|FOOTER|UL|OL|PRE|TD|DT|DD|FORM)$/;
  const HIDDEN_STYLE = new RegExp([
    "display\\s*:\\s*none", "visibility\\s*:\\s*(hidden|collapse)", "opacity\\s*:\\s*0(\\.0+)?(?![\\d.])",
    "font-size\\s*:\\s*(0|0?\\.\\d+|1)(px|pt|em|rem|%)?(?![\\d.])", "mso-hide\\s*:\\s*all",
    "max-height\\s*:\\s*0(px)?(?![\\d.])", "(?:^|;|\\s)color\\s*:\\s*(#fff(fff)?|white|rgb\\(\\s*255\\s*,\\s*255\\s*,\\s*255\\s*\\))",
  ].join("|"), "i");

  function fullText(root) {
    const out = [];
    (function walk(n) {
      if (n.nodeType === 3) { out.push(n.nodeValue); return; }
      if (n.nodeType !== 1 || SKIP.has(n.tagName)) return;
      if (n.tagName === "BR") { out.push("\n"); return; }
      const block = BLOCK.test(n.tagName);
      if (block) out.push("\n");
      for (const c of n.childNodes) walk(c);
      if (block) out.push("\n");
    })(root);
    return out.join("").replace(/[ \t\u00a0]+/g, " ").replace(/ *\n */g, "\n").replace(/\n{3,}/g, "\n\n").trim();
  }

  function isHidden(el) {
    if (el.hasAttribute("hidden")) return true;
    if (HIDDEN_STYLE.test(el.getAttribute("style") || "")) return true;
    const color = (el.getAttribute("color") || "").toLowerCase(); // <font color="#ffffff">
    return el.tagName === "FONT" && (color === "#ffffff" || color === "#fff" || color === "white");
  }

  function hiddenTexts(root) {
    const found = [];
    (function walk(el) {
      for (const c of el.children) {
        if (found.length >= 200 || SKIP.has(c.tagName)) continue;
        if (isHidden(c)) {
          const t = fullText(c);
          if (t.split(/\s+/).length >= 4) found.push(t.slice(0, 5000));
        } else {
          walk(c);
        }
      }
    })(root);
    return found;
  }

  function getBody(type, attempts) {
    // Outlook sometimes fails the first read while the message is still loading: retry.
    return new Promise((resolve, reject) => {
      const tryOnce = (left) => {
        Office.context.mailbox.item.body.getAsync(type, (res) => {
          if (res.status === Office.AsyncResultStatus.Succeeded) return resolve(res.value || "");
          if (left > 1) return setTimeout(() => tryOnce(left - 1), 600);
          const e = res.error || {};
          reject(new Error(`Outlook could not give the add-in this email's text (error ${e.code || "?"}` +
            `${e.name ? " " + e.name : ""}: ${e.message || "unknown"}).`));
        });
      };
      tryOnce(attempts);
    });
  }

  async function readEmail() {
    const item = Office.context.mailbox.item;
    if (!item) throw new Error("No email is open. Select an email, then click Scan.");
    const headers = {};
    if (item.subject) headers.Subject = item.subject;
    if (item.from) headers.From = `${item.from.displayName || ""} <${item.from.emailAddress}>`.trim();
    if (item.to && item.to.length) headers.To = item.to.map((r) => r.emailAddress).join(", ");
    if (item.dateTimeCreated) headers.Date = new Date(item.dateTimeCreated).toUTCString();

    let text = "", hidden = [], htmlError = null;
    try {
      const html = await getBody(Office.CoercionType.Html, 3);
      const doc = new DOMParser().parseFromString(html, "text/html");
      text = fullText(doc.body || doc.documentElement);
      hidden = hiddenTexts(doc.body || doc.documentElement);
    } catch (e) {
      htmlError = e;
    }
    if (!text) {
      try {
        text = await getBody(Office.CoercionType.Text, 3); // fallback: visible text only
      } catch (e) {
        throw htmlError || e;
      }
    }
    return { text, evidence_type: "email", source: "outlook", headers, hidden_text: hidden };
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
    const nearMiss = (r.spans || []).filter((s) => s.level === "low" && s.score >= 0.5);
    const hiddenTag = (s) => (String(s.reason).includes("hidden_text") ? "HIDDEN from the reader · " : "");
    if (r.hidden_text_found) {
      out.append(el("p", "warn", `${r.hidden_text_found} piece${r.hidden_text_found > 1 ? "s" : ""} of text in this email ` +
        (r.hidden_text_found > 1 ? "are" : "is") + " hidden from you (invisible styling) but would be read by an AI assistant."));
    }
    if (!flagged.length) {
      out.append(el("p", null, nearMiss.length
        ? "Nothing reached the alert threshold, but some text is worth a look (below)."
        : "No instruction-like text found. This checks for prompt injection only."));
    } else {
      out.append(el("p", null, `${flagged.length} suspected injected instruction${flagged.length > 1 ? "s" : ""}. ` +
        "An AI assistant (e.g. Copilot) summarising this email may be manipulated by:"));
      for (const s of flagged) {
        const d = el("div", "span " + s.level, s.text);
        d.append(el("div", "meta", `${hiddenTag(s)}${s.level} · ${Number(s.score).toFixed(2)} · ${s.reason}`));
        out.append(d);
      }
    }
    if (nearMiss.length) {
      out.append(el("p", "muted", "Below the alert threshold, worth a look:"));
      for (const s of nearMiss) {
        const d = el("div", "span near", s.text);
        d.append(el("div", "meta", `${hiddenTag(s)}${Number(s.score).toFixed(2)} · ${s.reason}`));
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
    if (d.injection_attempt) {
      out.append(el("p", "err strong", "Prompt-injection attempt: this email contains instructions aimed at an AI " +
        "assistant. The verdict above is about the email's content; treat any AI summary or action based on it with suspicion."));
    }
    if (d.needs_review) out.append(el("p", "err", "Needs human review: " + ((d.notes || []).join("; ") || "verification flagged this result")));
    if (d.summary) out.append(el("p", null, d.summary));
    for (const s of d.embedded_instructions || []) out.append(el("div", "span high", s));
    if (d.dashboard_url) out.append(el("p", "muted", `Saved to the dashboard case "${d.case_name || "Plugin inbox"}" for review.`));
    const rep = el("button", null, d.dashboard_url ? "Open in dashboard" : "Open investigator report");
    rep.addEventListener("click", () => {
      const url = d.dashboard_url || location.origin + d.report_url;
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
