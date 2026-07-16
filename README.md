# PE Threat Analyser  v2.0
**Static Malware Feature Extraction, Classification & Quarantine Tool**
CNS 3104 Project — Strathmore University

---

## Quick Start

```
pip install -r requirements.txt
python main.py
```

---

## VirusTotal API Key

Open `rules.json` and add your key at the very top, right after the opening `{`:

```json
{
  "virustotal_api_key": "YOUR_FREE_KEY_HERE",
  "suspicious_imports": { ...
```

Free key at: https://www.virustotal.com  (Sign up → Profile → API Key)

---

## Testing with Real Files (for Presentation)

For your presentation demo you do not need crafted samples.
Use files already on your machine:

**Clean files (low score expected):**
- C:\Windows\System32\notepad.exe
- C:\Windows\System32\calc.exe
- Any .exe from a legitimate installed program

**For a higher-scoring file:**
- Ask Dr. Ochieng for a controlled sample from the university lab
- MalwareBazaar (bazaar.abuse.ch) — academic/research repository

---

## Features

| Feature | Description |
|---------|-------------|
| Malware Classification | Ransomware, Trojan, Worm, Spyware, Backdoor, Rootkit, Adware, Dropper |
| Import API Categorisation | Groups APIs by behaviour: Injection, Network, Persistence, Evasion, etc. |
| Section Entropy Analysis | Per-section entropy with packer detection (UPX, Themida, VMProtect, etc.) |
| String Extraction | URLs, IPs, commands, Base64, onion addresses, blacklist keywords |
| PE Header Metadata | Architecture, timestamp anomaly, entry point, security mitigations |
| Digital Signature Check | Authenticode validity (full check on Windows) |
| Hashes | MD5, SHA1, SHA256 |
| VirusTotal Lookup | Hash-based lookup with per-engine results |
| Verdict Engine | CLEAN / LOW / SUSPICIOUS / HIGH / CRITICAL with recommended action |
| Quarantine | Move file, strip execute permissions, manage restore/delete |
| Report Export | Full JSON and plain-text TXT |
| Browser Extension | Chrome/Edge companion — checks downloads against VirusTotal |

---

## Project Structure

```
pe_threat_analyser/
├── main.py                        Entry point
├── rules.json                     Add VT API key here; scoring rules
├── requirements.txt
├── README.md
│
├── analysis/
│   ├── analyser.py                rules.json scoring + VirusTotal API
│   ├── malware_classifier.py      Malware type classification
│   ├── section_analyser.py        Section entropy, packers, overlay
│   ├── string_extractor.py        Suspicious string patterns
│   ├── pe_metadata.py             PE header, hashes, digital signature
│   ├── verdict_engine.py          Final score and verdict
│   └── quarantine.py              Quarantine engine
│
├── gui/
│   └── enhanced_gui.py            7-tab dark GUI
│
├── reports/
│   └── report_exporter.py         JSON + TXT export
│
├── browser_extension/             Chrome/Edge companion
│   ├── manifest.json
│   ├── background.js
│   ├── popup.html
│   ├── popup.js
│   └── icons/
│
└── quarantine/                    Quarantined files go here
```

---

## GUI Tabs

| Tab | Content |
|-----|---------|
| Overview | Verdict card, file info, hashes, signature, packer, classification bars |
| Imports | APIs grouped by behaviour category with risk levels |
| Sections | Entropy table, RWX flags, packer names |
| Strings | Extracted URLs, IPs, commands, Base64, blacklist hits |
| VirusTotal | Detection count and per-engine results |
| Quarantine | Manage quarantined files — restore or permanently delete |
| Report | Export JSON or TXT |

---

## Score Breakdown

| Signal | Max Points |
|--------|-----------|
| VirusTotal detections | 40 |
| Suspicious import categories | 15 |
| Packer detected | 10 |
| Suspicious strings / blacklist | 10 |
| Digital signature risk | 10 |
| Timestamp anomaly | 5 |
| Overlay present | 5 |
| No security mitigations | 3 |
| Process injection APIs | 5 |
| Anti-analysis APIs | 5 |

| Score | Risk | Verdict |
|-------|------|---------|
| 80–100 | CRITICAL | MALICIOUS |
| 60–79  | HIGH | LIKELY MALICIOUS |
| 40–59  | MEDIUM | SUSPICIOUS |
| 20–39  | LOW | POSSIBLY CLEAN |
| 0–19   | CLEAN | LIKELY BENIGN |

---

## Browser Extension Installation

1. Chrome/Edge → `chrome://extensions`
2. Enable **Developer Mode**
3. Click **Load unpacked** → select the `browser_extension/` folder
4. Click the shield icon → paste your VirusTotal API key
