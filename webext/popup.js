// Popup — summary view, JSON toggle, full-page scan, history + CSV export, metrics
// Adds: risk-colored vortex orb + message to background to update toolbar icon.

const out = document.getElementById("out");
const txt = document.getElementById("txt");
const btn = document.getElementById("scan");
const btnPage = document.getElementById("scanPage");
const statusEl = document.getElementById("status");
const summaryEl = document.getElementById("summary");
const toggleJsonBtn = document.getElementById("toggleJson");
const copyJsonBtn = document.getElementById("copyJson");
const exportCsvBtn = document.getElementById("exportCsv");
const historyList = document.getElementById("historyList");
const histCount = document.getElementById("histCount");
const refreshBtn = document.getElementById("refresh");
const metricsBox = document.getElementById("metrics");

let lastJson = null;
let jsonVisible = false;

// Risk color map (used for the header orb and inline accents)
const riskColors = {
  LOW: "#6AA9FF",
  MEDIUM: "#FFC107",
  HIGH: "#FF7043",
  CRITICAL: "#E53935"
};

function updateOrb(risk) {
  const dot = document.querySelector("header .dot");
  if (!dot) return;
  const R = (risk || "LOW").toUpperCase();
  const c = riskColors[R] || "#00e5ff";

  // Solid color glow for readability on dark bg
  dot.style.background = c;
  dot.style.boxShadow = `0 0 10px ${c}, 0 0 22px ${c}`;
}

function notifyBackgroundRisk(risk) {
  // Background will handle swapping toolbar icon to LOW/MEDIUM/HIGH/CRITICAL
  const R = (risk || "LOW").toUpperCase();
  try {
    chrome.runtime.sendMessage({ type: "SET_BADGE", risk: R });
  } catch { /* ignore */ }
}

const showJson = (json) => {
  out.textContent = JSON.stringify(json ?? {}, null, 2);
  out.style.display = jsonVisible ? "block" : "none";
};

function preferDomainOrHost(result) {
  // 1) intel domain
  const d0 = result?.details?.intel?.domains?.[0]?.domain;
  if (d0 && typeof d0 === "string") return d0;

  // 2) parse a URL from message and return host
  const msg = result?.message || "";
  try {
    // handle raw host ("x.com") and full URL
    if (/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(msg)) return msg;
    const u = new URL(msg);
    return u.hostname || u.host || msg;
  } catch { /* fall through */ }

  // 3) fallback to message preview
  return msg.slice(0, 60) || "—";
}

function renderSummary(json) {
  if (!json) { summaryEl.textContent = ""; return; }
  const risk = (json?.risk ?? "LOW").toUpperCase();
  const score = json?.score ?? 0;

  // Build top flags + ML prob if present
  const flags = Array.isArray(json?.flags) ? json.flags.slice(0, 3) : [];
  const mlProb = typeof json?.details?.ml_prob === "number" ? json.details.ml_prob : null;
  if (mlProb !== null) {
    const p = Math.round(Math.max(0, Math.min(100, mlProb)));
    flags.push(`ML model signal (prob≈${p}%)`);
  }
  const top = flags.length ? flags.join(" · ") : "No flags";

  const color = riskColors[risk] || "#98a6bd";
  summaryEl.setAttribute("data-risk", risk);
  summaryEl.innerHTML = `
    <div class="risk-${risk}">
      <strong>Risk:</strong> <b style="color:${color}">${risk}</b>
      <span class="pill">${score}/100</span><br/>
      ${top}
    </div>
  `;

  // NEW: Update the popup header orb + toolbar icon
  updateOrb(risk);
  notifyBackgroundRisk(risk);
}

async function callDetect(text, source="popup") {
  const cfg = await chrome.storage.sync.get(null);
  const apiBase = cfg?.apiBase ?? "http://127.0.0.1:8787";
  const headers = { "Content-Type": "application/json", "X-A3G1S-Client": source };
  if ((cfg?.apiToken ?? "").trim()) headers["X-A3G1S-Key"] = cfg.apiToken.trim();

  const body = {
    text,
    enable_recon: cfg?.enable_recon ?? true,
    enable_ml:     cfg?.enable_ml     ?? true,
    enable_intel:  cfg?.enable_intel  ?? true,
  };

  const res = await fetch(`${apiBase}/detect`, { method: "POST", headers, body: JSON.stringify(body) });
  if (!res.ok) {
    let extra = ""; try { const j = await res.json(); extra = j?.detail ? `: ${j.detail}` : ""; } catch {}
    throw new Error(`HTTP ${res.status}${extra}`);
  }
  return res.json();
}

async function loadHistory() {
  const { history = [] } = await chrome.storage.local.get("history");
  histCount.textContent = `(${history.length})`;
  if (!history.length) { historyList.textContent = "No scans yet."; return; }

  historyList.innerHTML = history.slice(0, 6).map(h => {
    const r = (h?.result?.risk || "").toUpperCase();
    const s = h?.result?.score ?? 0;
    const label = preferDomainOrHost(h?.result);
    const color = riskColors[r] || "#98a6bd";
    const when = new Date(h.ts).toLocaleTimeString();
    return `<div style="display:flex;gap:8px;align-items:center;margin:4px 0;">
      <span style="display:inline-block;width:8px;height:8px;border-radius:50%;background:${color}"></span>
      <span class="muted">${when}</span>
      <span><b style="color:${color}">${r || "?"}</b> <span class="pill">${s}/100</span></span>
      <span title="${label}" class="muted" style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;max-width:150px;">${label}</span>
    </div>`;
  }).join("");
}

async function loadMetrics() {
  try {
    const cfg = await chrome.storage.sync.get(null);
    const apiBase = cfg?.apiBase ?? "http://127.0.0.1:8787";
    const res = await fetch(`${apiBase}/metrics`);
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const j = await res.json();
    const br = j?.by_risk || {};
    const td = (j?.top_domains || []).map(([d,c]) => `${d} (${c})`).join(", ") || "—";
    metricsBox.innerHTML = `
      Total: <b>${j?.total ?? 0}</b><br/>
      Risk buckets: LOW ${br.LOW||0} · MED ${br.MEDIUM||0} · HIGH ${br.HIGH||0} · CRIT ${br.CRITICAL||0}<br/>
      Top domains: ${td}
    `;
  } catch (e) {
    metricsBox.textContent = `Metrics error: ${e?.message ?? String(e)}`;
  }
}

async function doScanFromText(source) {
  const text = txt.value?.trim();
  if (!text) { summaryEl.textContent = "Paste text first."; return; }
  statusEl.textContent = "Scanning…";
  try {
    const json = await callDetect(text, source);
    lastJson = json; renderSummary(json);
    jsonVisible = false; showJson(json);
    statusEl.textContent = "";
    await loadHistory();
    await loadMetrics();
  } catch (e) {
    summaryEl.textContent = `Error: ${e?.message ?? String(e)}`;
    statusEl.textContent = "";
  }
}

btn.addEventListener("click", () => doScanFromText("popup"));
document.addEventListener("keydown", (e) => {
  if ((e.ctrlKey || e.metaKey) && e.key === "Enter") doScanFromText("popup");
});

btnPage.addEventListener("click", async () => {
  statusEl.textContent = "Extracting page text…";
  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });

    // Return a PLAIN STRING from executeScript, coerce to string, then trim.
    const [{ result: pageText }] = await chrome.scripting.executeScript({
      target: { tabId: tab.id },
      func: () => (document && document.body && document.body.innerText) ? document.body.innerText : ""
    });

    const text = String(pageText || "").slice(0, 5000).trim();
    if (!text) { summaryEl.textContent = "No visible text on page."; statusEl.textContent = ""; return; }

    statusEl.textContent = "Scanning…";
    const json = await callDetect(text, "fullpage");
    lastJson = json; renderSummary(json);
    jsonVisible = false; showJson(json);
    statusEl.textContent = "";
    await loadHistory();
    await loadMetrics();
  } catch (e) {
    summaryEl.textContent = `Error: ${e?.message ?? String(e)}`;
    statusEl.textContent = "";
  }
});

toggleJsonBtn.addEventListener("click", () => {
  jsonVisible = !jsonVisible;
  toggleJsonBtn.textContent = jsonVisible ? "Hide JSON" : "Show JSON";
  showJson(lastJson);
});
copyJsonBtn.addEventListener("click", () => {
  navigator.clipboard.writeText(JSON.stringify(lastJson ?? {}, null, 2));
});

exportCsvBtn.addEventListener("click", async () => {
  const { history = [] } = await chrome.storage.local.get("history");
  const rows = [["timestamp","source","risk","score","label/message"]];
  for (const h of history) {
    const label = preferDomainOrHost(h?.result);
    rows.push([new Date(h.ts).toISOString(), h.source || "", (h?.result?.risk||""), (h?.result?.score||0), String(label).replace(/\n/g," ")]);
  }
  const csv = rows.map(r => r.map(x => `"${String(x).replace(/"/g,'""')}"`).join(",")).join("\n");
  const blob = new Blob([csv], { type: "text/csv" });
  const url = URL.createObjectURL(blob);
  chrome.downloads ? chrome.downloads.download({ url, filename: "a3g1s_history.csv" }) : window.open(url, "_blank");
});

refreshBtn.addEventListener("click", async (e) => {
  e.preventDefault();
  await loadHistory();
  await loadMetrics();
});

(async function init() {
  await loadHistory();
  await loadMetrics();

  // On open, if there is recent history, reflect its risk in the orb & toolbar
  try {
    const { history = [] } = await chrome.storage.local.get("history");
    const latestRisk = (history?.[0]?.result?.risk || "LOW").toUpperCase();
    updateOrb(latestRisk);
    notifyBackgroundRisk(latestRisk);
  } catch { /* ignore */ }
})();
