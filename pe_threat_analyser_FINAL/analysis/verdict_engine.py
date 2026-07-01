"""
verdict_engine.py
-----------------
Combines all analysis results into a single structured verdict with
risk level, primary threat classification, and recommended action.

Usage:
    from analysis.verdict_engine import generate_verdict, calculate_score
"""


# ─────────────────────────────────────────────────────────────────────────────
# SCORING WEIGHTS
# Each factor contributes points to the overall suspicion score (0–100).
# ─────────────────────────────────────────────────────────────────────────────

def calculate_score(
    entropy_score=0,
    vt_detections=0,
    vt_total=0,
    suspicious_imports_count=0,
    packer_detected=False,
    has_overlay=False,
    blacklist_hits=0,
    suspicious_strings_score=0,
    signature_risk="UNKNOWN",
    timestamp_flags=0,
    no_security_mitigations=False,
    process_injection_apis=0,
    anti_analysis_apis=0
):
    """
    Calculate an overall suspicion score (0–100) from individual signals.

    Parameters: all optional int/bool/str values from other analysers.

    Returns:
        int: suspicion score clamped to 0–100
    """
    score = 0

    # ── VirusTotal detections (max 40 points) ─────────────────────────────
    if vt_total > 0:
        detection_ratio = vt_detections / vt_total
        if detection_ratio >= 0.5:
            score += 40
        elif detection_ratio >= 0.2:
            score += 30
        elif detection_ratio >= 0.05:
            score += 20
        elif vt_detections > 0:
            score += 10

    # ── Suspicious imports / API categories found (max 15 points) ─────────
    score += min(suspicious_imports_count * 2, 15)

    # ── Packer detected (10 points) ───────────────────────────────────────
    if packer_detected:
        score += 10

    # ── Overlay present (5 points) ────────────────────────────────────────
    if has_overlay:
        score += 5

    # ── Blacklisted strings (max 10 points) ───────────────────────────────
    score += min(blacklist_hits * 3, 10)

    # ── Suspicious string patterns (max 10 points, passed in pre-calculated)
    score += min(suspicious_strings_score, 10)

    # ── Digital signature risk ────────────────────────────────────────────
    sig_score_map = {
        "CRITICAL": 10,
        "HIGH":     7,
        "MEDIUM":   3,
        "LOW":      0,
        "UNKNOWN":  2
    }
    score += sig_score_map.get(signature_risk, 0)

    # ── Suspicious timestamp (5 points) ──────────────────────────────────
    if timestamp_flags > 0:
        score += 5

    # ── No security mitigations (3 points) ───────────────────────────────
    if no_security_mitigations:
        score += 3

    # ── Process injection APIs (up to 5 points) ──────────────────────────
    score += min(process_injection_apis * 2, 5)

    # ── Anti-analysis/evasion APIs (up to 5 points) ──────────────────────
    score += min(anti_analysis_apis, 5)

    return min(int(score), 100)


# ─────────────────────────────────────────────────────────────────────────────
# VERDICT LEVELS
# ─────────────────────────────────────────────────────────────────────────────

VERDICT_LEVELS = [
    {
        "min_score": 80,
        "risk_level": "CRITICAL",
        "verdict":    "MALICIOUS",
        "color":      "#FF0000",
        "icon":       "🚨",
        "action":     (
            "DO NOT execute this file. Quarantine immediately. "
            "Submit to a sandbox for dynamic analysis. "
            "Investigate any systems that may have run this file."
        )
    },
    {
        "min_score": 60,
        "risk_level": "HIGH",
        "verdict":    "LIKELY MALICIOUS",
        "color":      "#FF4500",
        "icon":       "🔴",
        "action":     (
            "Treat as malicious until proven otherwise. "
            "Do not execute. Further investigation strongly recommended. "
            "Check VirusTotal and submit to sandbox."
        )
    },
    {
        "min_score": 40,
        "risk_level": "MEDIUM",
        "verdict":    "SUSPICIOUS",
        "color":      "#FFA500",
        "icon":       "🟡",
        "action":     (
            "Exercise caution. Verify file origin and integrity. "
            "Consider sandbox analysis before allowing execution. "
            "Check with file publisher if known."
        )
    },
    {
        "min_score": 20,
        "risk_level": "LOW",
        "verdict":    "POSSIBLY CLEAN",
        "color":      "#FFDD00",
        "icon":       "🟢",
        "action":     (
            "Low-risk indicators detected. "
            "Verify the file source is trustworthy. "
            "Standard caution is sufficient."
        )
    },
    {
        "min_score": 0,
        "risk_level": "CLEAN",
        "verdict":    "LIKELY BENIGN",
        "color":      "#00AA00",
        "icon":       "✅",
        "action":     (
            "No significant threat indicators detected. "
            "File appears to be a normal executable."
        )
    }
]


def _get_verdict_level(score):
    for level in VERDICT_LEVELS:
        if score >= level["min_score"]:
            return level
    return VERDICT_LEVELS[-1]


# ─────────────────────────────────────────────────────────────────────────────
# MAIN VERDICT FUNCTION
# ─────────────────────────────────────────────────────────────────────────────

def generate_verdict(
    score,
    classification_results=None,
    packer_results=None,
    vt_detections=0,
    vt_total=0,
    section_flags=None,
    blacklist_hits=None,
    metadata_flags=None,
    signature_info=None
):
    """
    Generate a complete structured verdict combining all analysis signals.

    Parameters:
        score                 (int):   Overall suspicion score (0–100)
        classification_results(list):  Output from classify_from_imports()
        packer_results        (list):  Output from detect_packer()
        vt_detections         (int):   Number of VT detections
        vt_total              (int):   Total VT engines checked
        section_flags         (list):  List of section flag strings
        blacklist_hits        (list):  Output from string_extractor
        metadata_flags        (list):  Flags from pe_metadata
        signature_info        (dict):  Output from check_signature()

    Returns:
        dict: Full structured verdict
    """
    level = _get_verdict_level(score)

    verdict = {
        "score":       score,
        "risk_level":  level["risk_level"],
        "verdict":     level["verdict"],
        "color":       level["color"],
        "icon":        level["icon"],
        "action":      level["action"],

        # Primary malware classification
        "primary_threat":       "No specific malware type identified",
        "primary_confidence":   0,
        "primary_description":  "",
        "primary_severity":     "",
        "all_classifications":  [],

        # Supporting evidence
        "key_indicators":    [],
        "vt_summary":        "",
        "packer_summary":    "",
        "signature_summary": "",

        # Detailed breakdown
        "score_breakdown": {}
    }

    # ── Malware classification ─────────────────────────────────────────────
    if classification_results:
        verdict["all_classifications"] = [
            {
                "type":        r[0],
                "confidence":  r[1]["confidence"],
                "severity":    r[1]["severity"],
                "description": r[1]["description"],
                "matched_apis":r[1]["matched_apis"]
            }
            for r in classification_results
        ]

        top = classification_results[0]
        verdict["primary_threat"]       = top[0]
        verdict["primary_confidence"]   = top[1]["confidence"]
        verdict["primary_description"]  = top[1]["description"]
        verdict["primary_severity"]     = top[1]["severity"]

    # ── VirusTotal summary ─────────────────────────────────────────────────
    if vt_total > 0:
        verdict["vt_summary"] = (
            f"{vt_detections} / {vt_total} antivirus engines "
            f"flagged this file as malicious "
            f"({round((vt_detections/vt_total)*100, 1)}% detection rate)"
        )
        verdict["key_indicators"].append(verdict["vt_summary"])
    elif vt_detections == 0 and vt_total == 0:
        verdict["vt_summary"] = "VirusTotal not checked or API key not configured"

    # ── Packer summary ────────────────────────────────────────────────────
    if packer_results:
        names = [p["name"] for p in packer_results]
        verdict["packer_summary"] = f"Packer/protector detected: {', '.join(names)}"
        verdict["key_indicators"].append(verdict["packer_summary"])

    # ── Signature summary ─────────────────────────────────────────────────
    if signature_info:
        verdict["signature_summary"] = (
            f"{signature_info.get('icon', '')} "
            f"Digital signature: {signature_info.get('label', 'Unknown')}"
        )
        if signature_info.get("risk") in ("CRITICAL", "HIGH"):
            verdict["key_indicators"].append(verdict["signature_summary"])

    # ── Section flags ─────────────────────────────────────────────────────
    if section_flags:
        for flag in section_flags[:5]:    # top 5 section issues
            verdict["key_indicators"].append(f"Section: {flag}")

    # ── Metadata flags ────────────────────────────────────────────────────
    if metadata_flags:
        for flag in metadata_flags[:3]:
            verdict["key_indicators"].append(f"Header: {flag}")

    # ── Blacklist hits ────────────────────────────────────────────────────
    if blacklist_hits:
        count = len(blacklist_hits)
        verdict["key_indicators"].append(
            f"{count} blacklisted string(s) found "
            f"(e.g. '{blacklist_hits[0]['matched_keyword']}')"
        )

    # ── Score breakdown explanation ───────────────────────────────────────
    verdict["score_breakdown"] = {
        "description": (
            "Score is calculated from: VirusTotal detections (up to 40pts), "
            "suspicious API imports (up to 15pts), packer detection (10pts), "
            "malicious strings (up to 10pts), digital signature (up to 10pts), "
            "section anomalies (5pts), metadata flags (5pts)."
        ),
        "total": score,
        "max":   100
    }

    return verdict


def format_verdict_for_display(verdict):
    """
    Format the verdict dict into lines suitable for display in a text widget.

    Parameters:
        verdict (dict): output from generate_verdict()

    Returns:
        list of (text, tag) tuples for use with tkinter Text widget tags
    """
    lines = []

    lines.append((
        f"{verdict['icon']}  VERDICT: {verdict['verdict']}  —  "
        f"Risk Level: {verdict['risk_level']}  —  "
        f"Score: {verdict['score']}/100\n",
        "verdict_header"
    ))

    if verdict["primary_threat"] != "No specific malware type identified":
        lines.append((
            f"Primary Threat: {verdict['primary_threat']} "
            f"({verdict['primary_confidence']}% confidence)\n",
            "threat_type"
        ))
        lines.append((
            f"Description: {verdict['primary_description']}\n\n",
            "normal"
        ))

    lines.append(("Recommended Action:\n", "section_header"))
    lines.append((f"{verdict['action']}\n\n", "normal"))

    if verdict["key_indicators"]:
        lines.append(("Key Indicators:\n", "section_header"))
        for indicator in verdict["key_indicators"]:
            lines.append((f"  • {indicator}\n", "indicator"))
        lines.append(("\n", "normal"))

    if verdict["all_classifications"]:
        lines.append(("Malware Classification Results:\n", "section_header"))
        for c in verdict["all_classifications"][:5]:
            bar_filled = int(c["confidence"] / 5)
            bar = "█" * bar_filled + "░" * (20 - bar_filled)
            lines.append((
                f"  {c['type']:<25} [{bar}] {c['confidence']}%  "
                f"[{c['severity']}]\n",
                "classification"
            ))

    return lines
