# PE Threat Analyser v2.0
**Static Malware Feature Extraction & Classification Tool**
CNS 3104 Project — Strathmore University

---

## Setup

1. **Install Python 3.8+** (https://www.python.org)

2. **Install dependencies:**
   ```
   pip install -r requirements.txt
   ```

3. **Run the tool:**
   ```
   python main.py
   ```

---

## VirusTotal (Optional)

To enable VirusTotal hash lookup, add your API key to `rules.json`:

```json
{
  "virustotal_api_key": "YOUR_FREE_API_KEY_HERE",
  ...
}
```

Get a free key at: https://www.virustotal.com

---

## Features

| Feature | Description |
|---------|-------------|
| Malware Classification | Identifies Ransomware, Trojan, Worm, Spyware, Backdoor, Rootkit, Adware, Dropper |
| Import API Categories | Groups APIs by behaviour (Network, Injection, Evasion, Persistence, etc.) |
| Section Analysis | Per-section entropy, packer detection, RWX flags, overlay detection |
| String Extraction | Extracts URLs, IPs, commands, Base64, onion addresses, blacklist keywords |
| PE Header Metadata | Architecture, timestamp, entry point, security mitigations, compile time |
| Digital Signature | Checks Authenticode signature validity (Windows only) |
| Hashes | MD5, SHA1, SHA256 |
| VirusTotal | Hash-based lookup (requires free API key) |
| Verdict Engine | Structured verdict with risk level and recommended action |
| Report Export | JSON and plain text report |

---

## Project Structure

```
pe_threat_analyser/
├── main.py                          Entry point
├── rules.json                       Scoring rules and suspicious API lists
├── requirements.txt
│
├── analysis/
│   ├── analyser.py                  Core orchestrator, rules.json, VirusTotal
│   ├── malware_classifier.py        Malware type classification
│   ├── section_analyser.py          Section entropy and packer detection
│   ├── string_extractor.py          Suspicious string extraction
│   ├── pe_metadata.py               PE header metadata and hashes
│   └── verdict_engine.py            Final verdict scoring
│
├── gui/
│   └── enhanced_gui.py              Full tabbed tkinter GUI
│
└── reports/
    └── report_exporter.py           JSON and TXT report export
```
