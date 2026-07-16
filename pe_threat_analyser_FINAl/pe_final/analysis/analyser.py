"""
analyser.py
Core orchestrator: reads rules.json, handles VirusTotal API lookup,
and provides rules-based import scoring.
"""
import json
import os
import requests

_RULES_PATH = os.path.join(os.path.dirname(__file__), "..", "rules.json")


def load_rules():
    try:
        with open(_RULES_PATH, "r") as f:
            return json.load(f)
    except Exception as e:
        print(f"[analyser] Could not load rules.json: {e}")
        return {}


def get_vt_api_key():
    """Re-reads rules.json every call so key changes are picked up without restart."""
    rules = load_rules()
    return rules.get("virustotal_api_key", "").strip()


RULES  = load_rules()
VT_URL = "https://www.virustotal.com/vtapi/v2/file/report"


def query_virustotal(sha256_hash):
    """
    Query VirusTotal for an existing report by SHA256 hash.

    Returns dict with keys:
        positives, total, scan_date, permalink, scans  — on success
        verbose_msg                                     — file not in VT DB
        error                                           — on failure
        not_in_database                                 — True if VT has no record
    """
    api_key = get_vt_api_key()

    if not api_key or api_key in ("", "YOUR_API_KEY_HERE",
                                   "paste_your_actual_key_here",
                                   "YOUR_FREE_KEY_HERE"):
        return {"error": "No VirusTotal API key configured. "
                         "Add 'virustotal_api_key' to rules.json."}
    try:
        params   = {"apikey": api_key, "resource": sha256_hash}
        response = requests.get(VT_URL, params=params, timeout=15)

        if response.status_code == 204:
            return {"error": "VirusTotal rate limit reached — wait 1 minute (free key limit is 4 requests/minute)."}
        if response.status_code == 403:
            return {"error": "VirusTotal API key rejected (403 Forbidden). "
                             "Check the key in rules.json is correct."}
        if response.status_code != 200:
            return {"error": f"HTTP {response.status_code} from VirusTotal."}

        data = response.json()

        if data.get("response_code") == 1:
            # File found and has scan results
            return {
                "positives":  data.get("positives", 0),
                "total":      data.get("total",     0),
                "scan_date":  data.get("scan_date", "N/A"),
                "permalink":  data.get("permalink", "N/A"),
                "scans":      data.get("scans",     {}),
                "sha256":     data.get("sha256",    sha256_hash),
            }
        elif data.get("response_code") == 0:
            # File has never been submitted to VT
            return {
                "positives":       0,
                "total":           0,
                "not_in_database": True,
                "verbose_msg":     (
                    "This file has never been submitted to VirusTotal.\n"
                    "It is a locally-generated test sample — VT only knows\n"
                    "about files that have been uploaded or seen in the wild.\n\n"
                    "The static analysis score above is based entirely on\n"
                    "local feature extraction (imports, strings, entropy)."
                )
            }
        else:
            return {"error": f"Unexpected VT response_code: {data.get('response_code')}"}

    except requests.Timeout:
        return {"error": "VirusTotal request timed out after 15 seconds."}
    except requests.ConnectionError:
        return {"error": "Cannot reach VirusTotal — check internet connection."}
    except Exception as e:
        return {"error": str(e)}


def score_imports_from_rules(imports_list):
    rules_imports   = RULES.get("suspicious_imports", {})
    severity_scores = RULES.get("severity_scores",
                                {"low": 1, "medium": 2, "high": 4, "critical": 8})
    category_severity = {
        "injection":     "critical",
        "persistence":   "high",
        "network":       "medium",
        "anti_analysis": "high"
    }
    results     = {}
    total_score = 0
    imp_lower   = [api.lower() for api in imports_list]

    for category, api_list in rules_imports.items():
        matched = [a for a in api_list
                   if any(a.lower() in imp for imp in imp_lower)]
        if matched:
            sev = category_severity.get(category, "medium")
            pts = severity_scores.get(sev, 2) * len(matched)
            total_score += pts
            results[category] = {
                "matched":  matched,
                "severity": sev,
                "points":   pts
            }

    return {"categories": results, "total_score": total_score}


def check_sections_from_rules(pe):
    legit_names  = RULES.get("legitimate_section_names", [])
    packer_names = RULES.get("packer_section_names",    [])
    sev_scores   = RULES.get("severity_scores", {"high": 4, "critical": 8})
    suspicious, packers, score = [], [], 0

    for section in pe.sections:
        name = section.Name.decode(errors="replace").rstrip("\x00").strip()
        if any(p.lower() == name.lower() for p in packer_names):
            packers.append(name)
            score += sev_scores.get("critical", 8)
        elif name not in legit_names and name:
            suspicious.append(name)
            score += sev_scores.get("high", 4)

    return {"suspicious_sections": suspicious,
            "packer_sections":     packers,
            "score":               score}


def get_verdict_from_rules(score):
    bands = RULES.get("verdict_bands", {
        "clean":            [0, 0],
        "low_risk":         [1, 5],
        "suspicious":       [6, 15],
        "likely_malicious": [16, 9999]
    })
    for label, (low, high) in bands.items():
        if low <= score <= high:
            return label.replace("_", " ").title()
    return "Unknown"
