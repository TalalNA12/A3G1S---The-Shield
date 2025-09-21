const $ = (id) => document.getElementById(id);
const apiBase = $("apiBase");
const apiToken = $("apiToken");
const enable_recon = $("enable_recon");
const enable_ml = $("enable_ml");
const enable_intel = $("enable_intel");
const statusEl = $("status");

const DEFAULTS = {
  apiBase: "http://127.0.0.1:8787",
  apiToken: "",
  enable_recon: true,
  enable_ml: true,
  enable_intel: true,
};

function load() {
  chrome.storage.sync.get(DEFAULTS, (cfg) => {
    apiBase.value = cfg?.apiBase ?? DEFAULTS.apiBase;
    apiToken.value = cfg?.apiToken ?? "";
    enable_recon.checked = !!(cfg?.enable_recon ?? DEFAULTS.enable_recon);
    enable_ml.checked = !!(cfg?.enable_ml ?? DEFAULTS.enable_ml);
    enable_intel.checked = !!(cfg?.enable_intel ?? DEFAULTS.enable_intel);
  });
}
function save() {
  chrome.storage.sync.set({
    apiBase: apiBase.value?.trim() || DEFAULTS.apiBase,
    apiToken: apiToken.value ?? "",
    enable_recon: !!enable_recon.checked,
    enable_ml: !!enable_ml.checked,
    enable_intel: !!enable_intel.checked,
  }, () => {
    statusEl.textContent = "Saved";
    setTimeout(() => (statusEl.textContent = ""), 1200);
  });
}

$("save").addEventListener("click", save);
document.addEventListener("DOMContentLoaded", load);
