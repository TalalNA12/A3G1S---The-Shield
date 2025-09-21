// Background — orb toolbar icon + badge by risk, selection/full-page scan, token auth, toast fallback

const DEFAULTS = {
  apiBase: "http://127.0.0.1:8787",
  apiToken: "",
  enable_recon: true,
  enable_ml: true,
  enable_intel: true,
  send_telemetry: true,
};

// Your new orb icons (put these files in /icons/)
const ICONS_BY_RISK = {
  LOW: "icons/orb_low.png",
  MEDIUM: "icons/orb_medium.png",
  HIGH: "icons/orb_high.png",
  CRITICAL: "icons/orb_critical.png",
};

// Fallback (keeps your current icons if an orb is missing)
const FALLBACK_ICON = {
  "16": "icons/16.png",
  "48": "icons/48.png",
  "128": "icons/128.png",
};

chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.create({
    id: "a3g1s-scan-selection",
    title: "A3G1S: Scan selection",
    contexts: ["selection"],
  });
  chrome.contextMenus.create({
    id: "a3g1s-scan-fullpage",
    title: "A3G1S: Scan full page",
    contexts: ["page"],
  });
  chrome.storage.sync.get(null, (cur) => {
    chrome.storage.sync.set({ ...DEFAULTS, ...(cur ?? {}) });
  });
  chrome.action.setBadgeText({ text: "" });
  // Default icon to LOW orb on install
  setActionIconByRisk("LOW");
});

function setActionIconByRisk(risk) {
  const R = (risk || "LOW").toUpperCase();
  const path = ICONS_BY_RISK[R];

  // If you have only one PNG per risk, you can still pass a single string:
  // chrome.action.setIcon({ path });

  // Pass a size map so Chrome picks the best size; we reuse the same PNG.
  if (path) {
    chrome.action.setIcon({
      path: {
        "16": path,
        "32": path,
        "48": path,
        "128": path,
      },
    }, () => {
      if (chrome.runtime.lastError) {
        // Fallback to your original icons if the orb PNGs aren't present
        chrome.action.setIcon({ path: FALLBACK_ICON });
      }
    });
  } else {
    chrome.action.setIcon({ path: FALLBACK_ICON });
  }
}

function riskToBadge(risk) {
  const R = (risk || "").toUpperCase();
  const colors = {
    LOW: [106, 169, 255, 255],
    MEDIUM: [255, 193, 7, 255],
    HIGH: [255, 112, 67, 255],
    CRITICAL: [229, 57, 53, 255],
  };
  const text = R ? R[0] : "";
  const color = colors[R] || [128, 128, 128, 255];

  // Badge text (L / M / H / C)
  chrome.action.setBadgeBackgroundColor({ color });
  chrome.action.setBadgeText({ text });

  // Swap extension toolbar icon based on risk
  const iconPath = {
    LOW: "icons/orb_low.png",
    MEDIUM: "icons/orb_medium.png",
    HIGH: "icons/orb_high.png",
    CRITICAL: "icons/orb_critical.png"
  }[R] || "icons/16.png";

  chrome.action.setIcon({
    path: {
      16: iconPath,
      48: iconPath,
      128: iconPath
    }
  });
}


async function callDetect(text, source = "bg") {
  const cfg = await chrome.storage.sync.get(null);
  const apiBase = cfg?.apiBase ?? DEFAULTS.apiBase;

  const headers = { "Content-Type": "application/json", "X-A3G1S-Client": source };
  if ((cfg?.apiToken ?? "").trim()) headers["X-A3G1S-Key"] = cfg.apiToken.trim();

  const body = {
    text,
    enable_recon: cfg?.enable_recon ?? DEFAULTS.enable_recon,
    enable_ml: cfg?.enable_ml ?? DEFAULTS.enable_ml,
    enable_intel: cfg?.enable_intel ?? DEFAULTS.enable_intel,
  };

  const res = await fetch(`${apiBase}/detect`, { method: "POST", headers, body: JSON.stringify(body) });
  if (!res.ok) {
    let extra = "";
    try { const j = await res.json(); extra = j?.detail ? `: ${j.detail}` : ""; } catch {}
    throw new Error(`HTTP ${res.status}${extra}`);
  }
  const json = await res.json();

  // Update badge & orb icon
  riskToBadge(json?.risk);

  // Save to local history (Phase 6.2)
  try {
    const { history = [] } = await chrome.storage.local.get("history");
    history.unshift({ ts: Date.now(), source, result: json });
    await chrome.storage.local.set({ history: history.slice(0, 50) });
  } catch {}
  return json;
}

// Fallback: show a minimal toast by injecting code when no content script listener
async function notifyTab(tabId, message) {
  try {
    await chrome.tabs.sendMessage(tabId, message);
  } catch {
    await chrome.scripting.executeScript({
      target: { tabId },
      func: (msg) => {
        const level = (msg?.error ? "error" : (msg?.payload?.risk || "info")).toString();
        const score = (msg?.payload?.score ?? 0).toString();
        const flags = (msg?.payload?.flags || []).slice(0,3).join(" · ") || (msg?.error || "Scan complete");
        const wrap = document.createElement("div");
        wrap.style.position = "fixed";
        wrap.style.right = "16px";
        wrap.style.bottom = "16px";
        wrap.style.zIndex = 2147483647;
        wrap.style.maxWidth = "380px";
        wrap.style.padding = "12px 14px";
        wrap.style.borderRadius = "12px";
        wrap.style.background = "rgba(15,15,20,.96)";
        wrap.style.color = "#e8eef7";
        wrap.style.font = "13px/1.4 system-ui,-apple-system,Segoe UI,Roboto,Arial";
        wrap.style.borderLeft = "6px solid";
        const colors = { info:"#6AA9FF", LOW:"#6AA9FF", MEDIUM:"#FFC107", HIGH:"#FF7043", CRITICAL:"#E53935", error:"#E53935" };
        wrap.style.borderLeftColor = colors[level] || "#6AA9FF";
        wrap.textContent = msg?.error ? ("A3G1S error: " + msg.error) : `A3G1S: ${level} (${score}/100)\n${flags}`;
        document.documentElement.appendChild(wrap);
        setTimeout(() => wrap.remove(), 6500);
      },
      args: [message],
    });
  }
}

// Context menu: scan selection or full page
chrome.contextMenus.onClicked.addListener(async (info, tab) => {
  if (info.menuItemId === "a3g1s-scan-selection") {
    const text = (info.selectionText || "").toString().trim();
    if (!text) return;
    try {
      const result = await callDetect(text, "selection");
      await notifyTab(tab.id, { type: "A3G1S_RESULT", payload: result });
    } catch (e) {
      await notifyTab(tab.id, { type: "A3G1S_RESULT", error: e?.message ?? String(e) });
    }
  }

  if (info.menuItemId === "a3g1s-scan-fullpage") {
    try {
      const [{ result: pageText }] = await chrome.scripting.executeScript({
        target: { tabId: tab.id },
        func: () => (document && document.body && document.body.innerText) ? document.body.innerText : ""
      });
      const text = String(pageText || "").slice(0, 5000).trim();
      if (!text) {
        await notifyTab(tab.id, { type: "A3G1S_RESULT", error: "No visible text on page." });
        return;
      }
      const scan = await callDetect(text, "fullpage");
      await notifyTab(tab.id, { type: "A3G1S_RESULT", payload: scan });
    } catch (e) {
      await notifyTab(tab.id, { type: "A3G1S_RESULT", error: e?.message ?? String(e) });
    }
  }
});

// Keep badge & icon in sync with popup orb
chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (msg?.type === "SET_BADGE" && msg.risk) {
    riskToBadge(msg.risk);
    sendResponse?.({ ok: true });
  }
});
