"""
analyser.py
-----------
Core analysis orchestrator.
Reads rules.json for scoring weights and suspicious import lists.
Handles VirusTotal API lookup.
Called by enhanced_gui.py to run the full analysis pipeline.
"""

import json
import os
import hashlib
import requests
import pefile

# ── Load rules from rules.json ─────────────────────────────────────────────
_RULES_PATH = os.path.join(os.path.dirname(__file__), "..", "rules.json")

def load_rules():
    try:
        with open(_RULES_PATH, "r") as f:
            return json.load(f)
    except Exception as e:
        print(f"[analyser] Could not load rules.json: {e}")
        return {}

RULES = load_rules()


# ─────────────────────────────────────────────────────────────────────────────
# VIRUSTOTAL
# ─────────────────────────────────────────────────────────────────────────────

VT_API_KEY = RULES.get("virustotal_api_key", "")
VT_URL      = "https://www.virustotal.com/vtapi/v2/file/report"


def query_virustotal(file_hash_sha256):
    """
    Query VirusTotal for an existing report using SHA256 hash.

    Parameters:
        file_hash_sha256 (str): SHA256 hash of the file.

    Returns:
        dict: VirusTotal response fields, or empty dict on failure.
    """
    if not VT_API_KEY or VT_API_KEY in ("", "YOUR_API_KEY_HERE"):
        return {
            "error": "No VirusTotal API key configured. "
                     "Add 'virustotal_api_key' to rules.json."
        }

    try:
        params = {"apikey": VT_API_KEY, "resource": file_hash_sha256}
        response = requests.get(VT_URL, params=params, timeout=15)

        if response.status_code == 200:
            data = response.json()
            if data.get("response_code") == 1:
                return {
                    "positives":  data.get("positives", 0),
                    "total":      data.get("total", 0),
                    "scan_date":  data.get("scan_date", "N/A"),
                    "permalink":  data.get("permalink", "N/A"),
                    "scans":      data.get("scans", {}),
                    "md5":        data.get("md5", ""),
                    "sha1":       data.get("sha1", ""),
                    "sha256":     data.get("sha256", ""),
                    "verbose_msg": data.get("verbose_msg", "")
                }
            elif data.get("response_code") == 0:
                return {
                    "positives": 0,
                    "total": 0,
                    "verbose_msg": "File not found in VirusTotal database. "
                                   "Submit file for scanning first."
                }
            else:
                return {"error": f"VT response_code: {data.get('response_code')}"}

        elif response.status_code == 403:
            return {"error": "Invalid VirusTotal API key (403 Forbidden)."}
        elif response.status_code == 204:
            return {"error": "VirusTotal API rate limit exceeded. "
                             "Wait 1 minute and try again (free key limit)."}
        else:
            return {"error": f"HTTP {response.status_code} from VirusTotal."}

    except requests.Timeout:
        return {"error": "VirusTotal request timed out after 15 seconds."}
    except requests.ConnectionError:
        return {"error": "No internet connection — cannot reach VirusTotal."}
    except Exception as e:
        return {"error": str(e)}


# ─────────────────────────────────────────────────────────────────────────────
# RULES-BASED IMPORT SCORING (your existing logic, preserved)
# ─────────────────────────────────────────────────────────────────────────────

def score_imports_from_rules(imports_list):
    """
    Score imports against the suspicious_imports categories in rules.json.
    Preserves your original scoring logic.

    Returns:
        dict: {category: [matched_apis], score: int, details: [...]}
    """
    rules_imports = RULES.get("suspicious_imports", {})
    severity_scores = RULES.get("severity_scores", {
        "low": 1, "medium": 2, "high": 4, "critical": 8
    })

    # Category → severity mapping
    category_severity = {
        "injection":     "critical",
        "persistence":   "high",
        "network":       "medium",
        "anti_analysis": "high"
    }

    results = {}
    total_score = 0
    imports_lower = [api.lower() for api in imports_list]

    for category, api_list in rules_imports.items():
        matched = []
        for rule_api in api_list:
            if any(rule_api.lower() in imp for imp in imports_lower):
                matched.append(rule_api)

        if matched:
            sev = category_severity.get(category, "medium")
            pts = severity_scores.get(sev, 2) * len(matched)
            total_score += pts
            results[category] = {
                "matched": matched,
                "severity": sev,
                "points": pts
            }

    return {
        "categories": results,
        "total_score": total_score
    }


def check_sections_from_rules(pe):
    """
    Check sections against rules.json packer names and legitimate names.
    Preserves your original section checking logic.

    Returns:
        dict: {suspicious_sections: [...], packer_sections: [...], score: int}
    """
    legit_names   = RULES.get("legitimate_section_names", [])
    packer_names  = RULES.get("packer_section_names", [])
    severity_scores = RULES.get("severity_scores", {"high": 4, "critical": 8})

    suspicious = []
    packers    = []
    score      = 0

    for section in pe.sections:
        name = section.Name.decode(errors="replace").rstrip("\x00").strip()
        name_lower = name.lower()

        # Check packer names
        if any(p.lower() == name_lower for p in packer_names):
            packers.append(name)
            score += severity_scores.get("critical", 8)
        elif name not in legit_names and name != "":
            suspicious.append(name)
            score += severity_scores.get("high", 4)

    return {
        "suspicious_sections": suspicious,
        "packer_sections": packers,
        "score": score
    }


def get_verdict_from_rules(score):
    """
    Map a raw score to a verdict label using rules.json verdict_bands.
    Preserves your original verdict logic.
    """
    bands = RULES.get("verdict_bands", {
        "clean":           [0, 0],
        "low_risk":        [1, 5],
        "suspicious":      [6, 15],
        "likely_malicious":[16, 9999]
    })

    for label, (low, high) in bands.items():
        if low <= score <= high:
            return label.replace("_", " ").title()

    return "Unknown"
