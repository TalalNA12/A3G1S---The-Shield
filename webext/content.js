// Content script — Vortex toasts + modal details

function makeToast(msg, level = "info", json = null) {
  const wrap = document.createElement("div");
  wrap.className = "a3g1s-toast";
  wrap.setAttribute("data-level", String(level).toUpperCase());

  const text = document.createElement("div");
  text.className = "a3g1s-toast-text";
  text.textContent = msg;

  const btn = document.createElement("button");
  btn.className = "a3g1s-toast-btn";
  btn.textContent = "Details";

  wrap.appendChild(text);
  wrap.appendChild(btn);
  document.documentElement.appendChild(wrap);

  // Auto-dismiss
  const timer = setTimeout(() => wrap.remove(), 6500);

  // Modal details
  btn.addEventListener("click", () => {
    clearTimeout(timer);
    showModal(msg, level, json);
    wrap.remove();
  });
}

function showModal(title, level, json) {
  const overlay = document.createElement("div");
  overlay.className = "a3g1s-modal-overlay";
  const modal = document.createElement("div");
  modal.className = "a3g1s-modal";

  const hdr = document.createElement("div");
  hdr.className = "a3g1s-modal-hdr";
  hdr.textContent = title;

  const pre = document.createElement("pre");
  pre.className = "a3g1s-modal-pre";
  pre.textContent = JSON.stringify(json ?? {}, null, 2);

  const row = document.createElement("div");
  row.className = "a3g1s-modal-row";

  const copyBtn = document.createElement("button");
  copyBtn.textContent = "Copy JSON";
  copyBtn.onclick = () => navigator.clipboard.writeText(pre.textContent);

  const closeBtn = document.createElement("button");
  closeBtn.textContent = "Close";
  closeBtn.onclick = () => overlay.remove();

  row.appendChild(copyBtn);
  row.appendChild(closeBtn);
  modal.appendChild(hdr);
  modal.appendChild(pre);
  modal.appendChild(row);
  overlay.appendChild(modal);
  document.documentElement.appendChild(overlay);
}

chrome.runtime.onMessage.addListener((msg) => {
  if (msg?.type !== "A3G1S_RESULT") return;

  if (msg?.error) {
    makeToast(`A3G1S error: ${msg.error}`, "ERROR");
    return;
  }

  const score = msg?.payload?.score ?? 0;
  const risk  = (msg?.payload?.risk  ?? "info").toString().toUpperCase();
  const flags = Array.isArray(msg?.payload?.flags) ? msg.payload.flags.slice(0,2) : [];
  const mlProb = typeof msg?.payload?.details?.ml_prob === "number" ? msg.payload.details.ml_prob : null;
  if (mlProb !== null) {
    const p = Math.round(Math.max(0, Math.min(100, mlProb)));
    flags.push(`ML≈${p}%`);
  }
  const top = flags.length ? flags.join(" · ") : "Scan complete";

  makeToast(`A3G1S: ${risk} (${score}/100)\n${top}`, risk, msg.payload);
});
