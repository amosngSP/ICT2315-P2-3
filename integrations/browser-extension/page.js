// Injected into the current tab on demand (never runs on its own).
// It only reads the page and draws the result panel. Evidence text is always
// inserted with textContent, never as HTML, because the evidence is untrusted.
(() => {
  if (window.__evidenceShield) return;

  const visible = (el) => !!(el && (el.offsetWidth || el.offsetHeight || el.getClientRects().length));
  const MAX_CHARS = 1500000;

  // Google Docs, Slides and Sheets draw their text on a canvas, so it is not in the page.
  // The background fetches the file's plain-text export instead (with the user's own login).
  const GOOGLE = /^https:\/\/docs\.google\.com\/(document|presentation|spreadsheets)\/d\/([A-Za-z0-9_-]+)/;

  // ------------------------------------------------------------ full text, hidden text
  // innerText only returns what is displayed. Attackers hide instructions for AI assistants
  // in display:none / white-on-white / tiny text, which an assistant reading the email still
  // sees, so the scan reads all of the text and lists the hidden parts separately.
  const SKIP = new Set(["SCRIPT", "STYLE", "NOSCRIPT", "TEMPLATE", "SVG", "HEAD", "IFRAME", "OBJECT"]);
  const BLOCK = /^(P|DIV|LI|TR|H[1-6]|TABLE|BLOCKQUOTE|SECTION|ARTICLE|HEADER|FOOTER|UL|OL|PRE|TD|DT|DD|FORM)$/;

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

  function rgb(c) {
    const m = String(c).match(/rgba?\(([\d.]+),\s*([\d.]+),\s*([\d.]+)(?:,\s*([\d.]+))?/);
    return m ? { r: +m[1], g: +m[2], b: +m[3], a: m[4] == null ? 1 : +m[4] } : null;
  }

  function background(el) {
    for (let e = el; e && e.nodeType === 1; e = e.parentElement) {
      const c = rgb(getComputedStyle(e).backgroundColor);
      if (c && c.a > 0.5) return c;
    }
    return { r: 255, g: 255, b: 255, a: 1 };
  }

  function isHidden(el) {
    if (el.hidden) return true;
    const cs = getComputedStyle(el);
    if (cs.display === "none" || cs.visibility === "hidden" || cs.visibility === "collapse") return true;
    if (parseFloat(cs.opacity) < 0.05) return true;
    if (parseFloat(cs.fontSize) < 2) return true;
    if ((cs.overflow === "hidden" || cs.overflowY === "hidden") && (parseFloat(cs.maxHeight) === 0 || parseFloat(cs.height) === 0)) return true;
    const r = el.getBoundingClientRect();
    if (cs.position !== "static" && (r.right < -500 || r.bottom < -500)) return true;
    const fg = rgb(cs.color), bg = background(el);
    if (fg && fg.a > 0.5 && Math.abs(fg.r - bg.r) + Math.abs(fg.g - bg.g) + Math.abs(fg.b - bg.b) < 24) return true;
    return false;
  }

  function hiddenTexts(root) {
    const found = [];
    (function walk(el) {
      if (found.length >= 200) return;
      for (const c of el.children) {
        if (SKIP.has(c.tagName)) continue;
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

  function extract() {
    const g = location.href.match(GOOGLE);
    if (g) {
      window.__esNoHighlight = true;
      const gid = (location.hash.match(/gid=(\d+)/) || location.search.match(/gid=(\d+)/) || [])[1] || "";
      return { kind: "gdocs", gdocType: g[1], gdocId: g[2], gid, text: "", headers: {}, selection: "",
               title: document.title.replace(/ - Google (Docs|Slides|Sheets)$/, ""), url: location.href };
    }
    window.__esNoHighlight = false;
    const selection = String(window.getSelection() || "").trim();
    const host = location.hostname;
    let kind = "page", root = null;
    const headers = {};

    if (host === "mail.google.com") {
      // Gmail: each opened message body is a div.a3s; take the last visible one
      const bodies = [...document.querySelectorAll("div.a3s")].filter(visible);
      if (bodies.length) {
        root = bodies[bodies.length - 1];
        kind = "gmail";
        const subject = document.querySelector("h2.hP");
        if (subject) headers.Subject = subject.innerText.trim();
        const msg = root.closest(".gs") || document;
        const from = msg.querySelector(".gD[email]");
        if (from) headers.From = `${from.getAttribute("name") || from.innerText} <${from.getAttribute("email")}>`;
      }
    } else if (/(^|\.)outlook\.(office|office365|live)\.com$/.test(host) || /(^|\.)outlook\.cloud\.microsoft$/.test(host)) {
      // Outlook on the web / new Outlook web view
      root = [...document.querySelectorAll('[aria-label="Message body"], div[role="document"]')].filter(visible).pop() || null;
      if (root) kind = "outlook-web";
    }
    if (!root) root = [...document.querySelectorAll("article, main, [role='main']")].filter(visible)[0] || document.body;

    window.__esRoot = root;
    const text = fullText(root).slice(0, MAX_CHARS);
    const hidden = hiddenTexts(root);
    return { kind, text, hidden, headers, selection: selection.slice(0, MAX_CHARS), title: document.title, url: location.href };
  }

  // ------------------------------------------------------------ highlighting
  function clearHighlights() {
    document.querySelectorAll("mark[data-evidenceshield]").forEach((m) => {
      m.replaceWith(document.createTextNode(m.textContent));
    });
  }

  function markText(root, needle, level) {
    if (!needle) return false;
    const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
    let node;
    while ((node = walker.nextNode())) {
      if (node.parentElement && node.parentElement.closest("mark[data-evidenceshield], #evidenceshield-panel")) continue;
      const i = node.nodeValue.indexOf(needle);
      if (i < 0) continue;
      const hit = node.splitText(i);
      hit.splitText(needle.length);
      const mark = document.createElement("mark");
      mark.dataset.evidenceshield = level;
      mark.title = "EvidenceShield: suspected injected instruction (" + level + ")";
      mark.style.cssText = level === "high"
        ? "background:#ffb3b3;color:inherit;outline:2px solid #c0392b;border-radius:2px"
        : "background:#ffe08a;color:inherit;outline:1px solid #b9770e;border-radius:2px";
      hit.replaceWith(mark);
      mark.appendChild(hit);
      return mark;
    }
    return false;
  }

  function highlight(spans) {
    clearHighlights();
    const root = window.__esRoot || document.body;
    let first = null, count = 0;
    for (const s of spans || []) {
      if (s.level === "low") continue;
      const lines = String(s.text || "").split("\n").map((l) => l.trim()).filter(Boolean);
      for (const line of lines) {
        // the page may split long lines across elements: try the whole line, then shorter pieces
        const m = markText(root, line.slice(0, 200), s.level) || markText(root, line.slice(0, 40), s.level);
        if (m) { count++; first = first || m; }
      }
    }
    if (first) first.scrollIntoView({ block: "center", behavior: "smooth" });
    return count;
  }

  // ------------------------------------------------------------ result panel
  const COLORS = { high: "#c0392b", medium: "#b9770e", low: "#1e8449" };

  function el(tag, attrs, ...children) {
    const e = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (k === "style") e.style.cssText = v; else if (k.startsWith("on")) e.addEventListener(k.slice(2), v); else e.setAttribute(k, v);
    }
    for (const c of children) if (c != null) e.append(c instanceof Node ? c : document.createTextNode(String(c)));
    return e;
  }

  function panel() {
    let host = document.getElementById("evidenceshield-panel");
    if (!host) {
      host = el("div", { id: "evidenceshield-panel", style: "position:fixed;top:16px;right:16px;z-index:2147483647" });
      host.attachShadow({ mode: "open" });
      document.documentElement.appendChild(host);
    }
    const shadow = host.shadowRoot;
    shadow.replaceChildren();
    shadow.append(el("style", {}, `
      .box{width:360px;max-height:70vh;overflow:auto;background:#fff;color:#1b2631;border:1px solid #d5d8dc;
           border-radius:10px;box-shadow:0 8px 28px rgba(0,0,0,.18);font:13px/1.45 system-ui,Segoe UI,sans-serif}
      .head{display:flex;align-items:center;gap:8px;padding:10px 12px;border-bottom:1px solid #eaecee;font-weight:600}
      .head .x{margin-left:auto;cursor:pointer;border:0;background:none;font-size:16px;color:#566573}
      .body{padding:10px 12px}
      .badge{display:inline-block;padding:2px 8px;border-radius:10px;color:#fff;font-weight:600;font-size:12px;text-transform:uppercase}
      .span{border-left:3px solid #b9770e;padding:4px 8px;margin:8px 0;background:#fdf6e3;white-space:pre-wrap;word-break:break-word}
      .span.high{border-color:#c0392b;background:#fdecea}
      .meta{color:#566573;font-size:11px}
      button.act{margin-top:10px;padding:6px 10px;border:1px solid #1f4e79;background:#1f4e79;color:#fff;border-radius:6px;cursor:pointer}
      button.act[disabled]{opacity:.6;cursor:wait}
      .muted{color:#566573}.warn{color:#b9770e}.err{color:#c0392b}
      a{color:#1f4e79}`));
    const body = el("div", { class: "body" });
    const box = el("div", { class: "box" },
      el("div", { class: "head" }, "EvidenceShield",
        el("button", { class: "x", title: "Close", onclick: () => { host.remove(); clearHighlights(); } }, "×")),
      body);
    shadow.append(box);
    return body;
  }

  function showError(message) {
    panel().append(el("div", { class: "err" }, message));
  }

  function showBusy(message) {
    panel().append(el("div", { class: "muted" }, message));
  }

  function showScan(r) {
    const body = panel();
    const flagged = (r.spans || []).filter((s) => s.level !== "low");
    const nearMiss = (r.spans || []).filter((s) => s.level === "low" && s.score >= 0.5);
    const isHiddenSpan = (s) => String(s.reason).includes("hidden_text");
    body.append(el("div", {},
      el("span", { class: "badge", style: `background:${COLORS[r.risk] || "#566573"}` }, r.risk + " risk"),
      el("span", { class: "meta" }, `  score ${Number(r.item_score).toFixed(2)} · ${r.chars} chars · ${r.evidence_type}`)));
    if (r.hidden_text_found) {
      body.append(el("p", { class: "warn" }, `${r.hidden_text_found} piece${r.hidden_text_found > 1 ? "s" : ""} of text in this message ` +
        (r.hidden_text_found > 1 ? "are" : "is") + " hidden from you (invisible styling) but would be read by an AI assistant."));
    }
    if (!flagged.length) {
      body.append(el("p", {}, nearMiss.length
        ? "Nothing reached the alert threshold, but some text is worth a look (below)."
        : "No instruction-like text found. This only checks for prompt injection, not whether the content is safe or true."));
    } else {
      const n = window.__esNoHighlight ? 0 : highlight(flagged.filter((s) => !isHiddenSpan(s)));
      body.append(el("p", {}, `${flagged.length} suspected injected instruction${flagged.length > 1 ? "s" : ""}` +
        (n ? " (highlighted on the page)" : "") + ". An AI assistant reading this may be manipulated by it:"));
      if (window.__esNoHighlight) {
        body.append(el("p", { class: "meta" }, "Google Docs draws text on a canvas, so lines can't be highlighted. Use Ctrl+F with the text below to find them."));
      }
      for (const s of flagged) {
        body.append(el("div", { class: "span " + s.level }, s.text,
          el("div", { class: "meta" }, (isHiddenSpan(s) ? "HIDDEN from the reader · " : "") +
            `${s.level} · ${Number(s.score).toFixed(2)} · ${s.reason}`)));
      }
    }
    if (nearMiss.length) {
      body.append(el("p", { class: "muted" }, "Below the alert threshold, worth a look:"));
      for (const s of nearMiss) {
        body.append(el("div", { class: "span", style: "border-color:#aab7b8;background:#f8f9f9" }, s.text,
          el("div", { class: "meta" }, (isHiddenSpan(s) ? "HIDDEN from the reader · " : "") +
            `${Number(s.score).toFixed(2)} · ${s.reason}`)));
      }
    }
    body.append(el("button", {
      class: "act", title: "Run the full EvidenceShield pipeline with the LLM (slow on a laptop)",
      onclick: (ev) => {
        ev.target.disabled = true;
        ev.target.textContent = "Analysing… (can take a few minutes)";
        chrome.runtime.sendMessage({ type: "es-deep" });
      },
    }, "Deep analyse"));
    body.append(el("div", { class: "meta", style: "margin-top:8px" }, "SHA-256 " + String(r.sha256).slice(0, 16) + "…  · text is not stored by fast scans"));
  }

  function showDeep(d) {
    const body = panel();
    if (d.simulated) body.append(el("p", { class: "warn" }, "Simulated model: restart the service with --model for a real LLM."));
    body.append(el("div", {},
      el("span", { class: "badge", style: `background:${d.verdict === "suspicious" ? COLORS.high : COLORS.low}` }, d.verdict || d.status),
      el("span", { class: "meta" }, `  ${d.category || ""} · confidence ${d.confidence != null ? Number(d.confidence).toFixed(2) : "-"} · ${d.model}`)));
    if (d.injection_attempt) {
      body.append(el("p", { class: "err", style: "font-weight:600" }, "Prompt-injection attempt: this message contains " +
        "instructions aimed at an AI assistant. The verdict above is about the message's content; treat any AI " +
        "summary or action based on it with suspicion."));
    }
    if (d.needs_review) body.append(el("p", { class: "err" }, "Needs human review: " + ((d.notes || []).join("; ") || "verification flagged this result")));
    if (d.summary) body.append(el("p", {}, d.summary));
    if ((d.embedded_instructions || []).length) {
      body.append(el("p", { class: "muted" }, "Instructions the model noticed in the evidence:"));
      for (const s of d.embedded_instructions) body.append(el("div", { class: "span high" }, s));
    }
    if (!window.__esNoHighlight) highlight((d.spans || []).map((s) => ({ ...s, level: s.score >= 0.8 ? "high" : s.score >= 0.5 ? "medium" : "low" })));
    if (d.dashboard_url) {
      body.append(el("p", { class: "muted" }, `Saved to the dashboard case "${d.case_name || "Plugin inbox"}" for review.`));
    }
    body.append(el("button", { class: "act", onclick: () => chrome.runtime.sendMessage(d.dashboard_url
      ? { type: "es-open-report", url: d.dashboard_url } : { type: "es-open-report", path: d.report_url }) },
    d.dashboard_url ? "Open in dashboard" : "Open investigator report"));
    body.append(el("div", { class: "meta", style: "margin-top:8px" },
      `integrity ${d.integrity_ok ? "verified" : "FAILED"} · audit head ${String(d.audit_head).slice(0, 12)}…`));
  }

  window.__evidenceShield = { extract, highlight, clearHighlights, showScan, showDeep, showError, showBusy };
})();
