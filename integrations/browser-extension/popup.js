const $ = (id) => document.getElementById(id);

async function refresh() {
  try {
    const h = await esHealth();
    $("dot").className = "dot ok";
    $("status").textContent = "Local service running";
    $("meta").textContent = `Detector: ${h.detector.ml || "rules only"} · Deep analysis: ${h.deep_model}` +
      (h.deep_simulated ? " (simulated)" : "");
  } catch (e) {
    $("dot").className = "dot bad";
    $("status").textContent = "Service not running";
    $("meta").textContent = "In the EvidenceShield folder run: evidenceshield serve";
    $("scanPage").disabled = $("scanSel").disabled = true;
  }
}

async function scan(useSelection) {
  $("err").textContent = "";
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab || !/^https?:|^file:/.test(tab.url || "")) {
    $("err").textContent = "This page cannot be scanned (browser pages and the extension store are protected).";
    return;
  }
  $("scanPage").disabled = $("scanSel").disabled = true;
  const res = await chrome.runtime.sendMessage({ type: "es-scan", tabId: tab.id, useSelection });
  if (res && res.ok) window.close();
  else {
    $("err").textContent = (res && res.error) || "Scan failed.";
    $("scanPage").disabled = $("scanSel").disabled = false;
  }
}

$("scanPage").addEventListener("click", () => scan(false));
$("scanSel").addEventListener("click", () => scan(true));
$("options").addEventListener("click", (e) => { e.preventDefault(); chrome.runtime.openOptionsPage(); });
refresh();
