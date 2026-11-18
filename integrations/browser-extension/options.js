const url = document.getElementById("url");
const msg = document.getElementById("msg");

esSettings().then((s) => { url.value = s.serviceUrl; });

document.getElementById("save").addEventListener("click", async () => {
  const value = url.value.trim().replace(/\/+$/, "");
  let parsed;
  try { parsed = new URL(value); } catch (_) { msg.textContent = "Not a valid address."; return; }
  if (!["localhost", "127.0.0.1"].includes(parsed.hostname)) {
    msg.textContent = "Only a service on this computer is allowed.";
    return;
  }
  await chrome.storage.sync.set({ serviceUrl: value });
  msg.textContent = "Saved. Testing…";
  try {
    const h = await esHealth();
    msg.textContent = `Connected: ${h.config}, deep model ${h.deep_model}`;
  } catch (e) {
    msg.textContent = e.message;
  }
});
