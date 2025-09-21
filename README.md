# 🛡 A3G1S — The Shield

> **Where deception breaks.**  
> An advanced browser-integrated engine for detecting scam, fraud, and malicious domains — powered by heuristics, recon, ML, and intel feeds.

---

## ✨ Features

- **Core Engine (CLI + API)**
  - Text / domain / URL scanning with recon + ML + intel signals.
  - Configurable thresholds, toggles (`--no-recon`, `--no-ml`, `--no-intel`).
  - JSON output and operator-friendly runbook.
  - Metrics endpoint with risk buckets, top domains.

- **Operator Layer**
  - Threshold flagging with exit codes.
  - Cache inspection / clear commands.
  - Runbook documentation for tuning thresholds.

- **Web Extension (Phase 6)**
  - **Popup UI**
    - Paste text or scan full page.
    - Risk summary card with score + top flags.
    - JSON toggle + copy.
    - History (latest 50) with domain labels.
    - Metrics (totals, buckets, top domains).
    - Export history as CSV.
  - **Risk Orb**
    - Animated glowing orb that pulses with risk (LOW → CRITICAL).
    - Syncs with toolbar badge.
  - **Context Menus**
    - Right-click → scan selection.
    - Right-click → scan full page.
  - **Toasts & Modals**
    - Ares Vortex styled toast notifications in-page.
    - “Details” modal with full JSON + copy button.
  - **Icons & Branding**
    - Strong Greek Α (Aegis) as primary icon.
    - Risk orb set (low/med/high/critical).
    - Vortex color scheme.

---

## 🏗️ Installation

### CLI / Backend
1. Clone the repo:
   ```bash
   git clone https://github.com/4R3S-VX/A3G1S.git
   cd A3G1S
Install requirements:

bash
Copy code
pip install -r requirements.txt
Run the API:

bash
Copy code
python -m uvicorn server.app:app --reload --host 127.0.0.1 --port 8787
Browser Extension
Open chrome://extensions in Chrome (or about:debugging#/runtime/this-firefox in Firefox).

Enable Developer Mode.

Click Load unpacked and select the extension/ folder.

The A3G1S orb icon should appear in your toolbar.

📸 Screenshots
Popup UI	Risk Orb	Toast

⚙️ Configuration
API base: http://127.0.0.1:8787 (default, configurable in options.html)

Token auth supported via X-A3G1S-Key

Operator flags:

--threshold N → set CI/CD fail threshold

--inspect-cache / --clear-cache

--no-recon / --no-ml / --no-intel

📊 Metrics Endpoint
Visit:

arduino
Copy code
http://127.0.0.1:8787/metrics
Returns JSON:

json
Copy code
{
  "total": 42,
  "by_risk": { "LOW": 10, "MEDIUM": 20, "HIGH": 9, "CRITICAL": 3 },
  "top_domains": [["example.com", 12], ["scam-site.top", 5]]
}
🚀 Roadmap
 Phase 1–5: Core engine + operator layer

 Phase 6: Browser extension (popup, toasts, orb, history, metrics)

 Phase 7: Deployment & distribution

Chrome Web Store + Firefox Add-on

Store listing assets (screenshots, description)

Cross-browser compatibility

 Phase 8: Operator dashboard (web UI)

 Phase 9: Advanced telemetry & visualization (ShadowKey integration)

🎨 Branding
Theme: Ares Vortex — glitch, neon, Greek war-god energy.

Logo/Icon: Greek Α (Aegis shield) in crimson.

Colors:

Low → #6AA9FF

Medium → #FFC107

High → #FF7043

Critical → #E53935

Accent → #00E5FF

🤝 Contributing
PRs welcome!
Guidelines:

Keep UI consistent with Ares Vortex theme.

Comment code thoroughly.

Extend test coverage for each new phase.

📜 License
MIT License © 2025 Ares Vortex