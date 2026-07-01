"""
main.py
-------
Entry point for PE Threat Analyser v2.0.

Run:
    python main.py

Features:
  - Malware type classification (Ransomware, Trojan, Worm, Spyware, etc.)
  - Import API behaviour categorisation
  - Per-section entropy analysis with packer detection
  - Suspicious string extraction (URLs, IPs, commands, blacklist keywords)
  - PE header metadata with anomaly flags
  - Digital signature verification (Windows only)
  - Structured verdict with risk level and recommended action
  - JSON and TXT report export
  - VirusTotal hash lookup (requires API key in rules.json)
"""

import tkinter as tk
from gui.enhanced_gui import EnhancedPEAnalyserGUI


def main():
    root = tk.Tk()
    app = EnhancedPEAnalyserGUI(root)
    root.mainloop()


if __name__ == "__main__":
    main()
