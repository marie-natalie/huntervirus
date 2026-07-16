"""
verdict_engine.py
Calculates a composite risk score and generates a structured verdict.

Designed to produce meaningful scores WITHOUT a VirusTotal API key,
using static analysis signals only.

Score breakdown:
  Import category risk weighting  : 0-40 pts  (main signal)
  Process injection APIs          : 0-12 pts
  Anti-analysis APIs              : 0-10 pts
  Blacklist keyword hits          : 0-10 pts
  Suspicious strings              : 0-8  pts
  No security mitigations         : 0-5  pts
  Timestamp anomaly               : 0-5  pts
  Packer detected                 : 0-5  pts
  Overlay present                 : 0-3  pts
  Signature risk                  : 0-5  pts
  VirusTotal (bonus when key set) : 0-20 pts
"""

# Risk weight per category risk level
CATEGORY_RISK_WEIGHTS = {
    "CRITICAL": 8,
    "HIGH":     5,
    "MEDIUM":   3,
    "LOW":      1,
    "NORMAL":   0,
    "CLEAN":    0,
}

VERDICT_BANDS = [
    (80, 100, "CRITICAL", "MALICIOUS",        "🔴",
     "DELETE or quarantine immediately. Do not open or execute."),
    (60,  79, "HIGH",     "LIKELY MALICIOUS",  "🟠",
     "Quarantine and investigate. Multiple high-confidence malware indicators present."),
    (40,  59, "MEDIUM",   "SUSPICIOUS",        "🟡",
     "Treat with caution. Suspicious indicators detected — verify source before opening."),
    (20,  39, "LOW",      "POSSIBLY CLEAN",    "🟢",
     "Low indicator count. Likely safe but confirm the file origin."),
    ( 0,  19, "CLEAN",    "LIKELY BENIGN",     "✅",
     "No significant indicators found. File appears clean."),
]


def calculate_score(
    vt_detections=0, vt_total=0,
    suspicious_imports_count=0,
    import_categories=None,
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
    import_categories: dict of {category_name: {risk: str, apis: list}}
                       If provided, uses risk-weighted scoring.
                       Falls back to suspicious_imports_count if not provided.
    """
    score = 0

    # ── Import category risk-weighted score (0-40 pts) ────────────────────
    if import_categories:
        cat_score = 0
        for cat_name, cat_data in import_categories.items():
            risk   = cat_data.get("risk", "MEDIUM")
            weight = CATEGORY_RISK_WEIGHTS.get(risk, 3)
            cat_score += weight
        score += min(cat_score, 40)
    else:
        # Fallback: flat 5 pts per category, max 40
        score += min(suspicious_imports_count * 5, 40)

    # ── Process injection APIs (0-12 pts) ─────────────────────────────────
    if process_injection_apis > 0:
        score += min(process_injection_apis * 3, 12)

    # ── Anti-analysis APIs (0-10 pts) ─────────────────────────────────────
    if anti_analysis_apis > 0:
        score += min(anti_analysis_apis * 2, 10)

    # ── Blacklist keyword hits (0-10 pts) ─────────────────────────────────
    if blacklist_hits > 0:
        score += min(blacklist_hits * 3, 10)

    # ── Suspicious strings (0-8 pts) ──────────────────────────────────────
    score += min(suspicious_strings_score, 8)

    # ── No security mitigations (0-5 pts) ────────────────────────────────
    if no_security_mitigations:
        score += 5

    # ── Timestamp anomaly (0-5 pts) ───────────────────────────────────────
    if timestamp_flags > 0:
        score += min(timestamp_flags * 5, 5)

    # ── Packer detected (0-5 pts) ─────────────────────────────────────────
    if packer_detected:
        score += 5

    # ── Overlay (0-3 pts) ─────────────────────────────────────────────────
    if has_overlay:
        score += 3

    # ── Signature risk (0-5 pts) ──────────────────────────────────────────
    sig_scores = {
        "CLEAN": 0, "LOW": 1, "MEDIUM": 3,
        "HIGH": 5, "CRITICAL": 5, "UNKNOWN": 3
    }
    score += sig_scores.get(signature_risk, 3)

    # ── VirusTotal bonus (0-20 pts) ───────────────────────────────────────
    if vt_total > 0:
        ratio = vt_detections / vt_total
        score += min(int(ratio * 20), 20)

    return min(score, 100)


def generate_verdict(
    score, classification_results=None,
    packer_results=None, vt_detections=0, vt_total=0,
    section_flags=None, blacklist_hits=None,
    metadata_flags=None, signature_info=None
):
    if classification_results is None: classification_results = []
    if packer_results         is None: packer_results         = []
    if section_flags          is None: section_flags          = []
    if blacklist_hits         is None: blacklist_hits         = []
    if metadata_flags         is None: metadata_flags         = []
    if signature_info         is None: signature_info         = {}

    for low, high, risk_level, verdict_label, icon, action in VERDICT_BANDS:
        if low <= score <= high:
            break
    else:
        risk_level, verdict_label, icon, action = (
            "UNKNOWN", "INCONCLUSIVE", "❓", "Unable to determine.")

    primary_threat = "None identified"
    primary_conf   = 0
    if classification_results:
        top = classification_results[0]
        primary_threat = top[0] if isinstance(top, tuple) else top.get("type", "")
        d = top[1] if isinstance(top, tuple) else top
        primary_conf = d.get("confidence", 0) if isinstance(d, dict) else 0

    key_indicators = []
    if vt_total > 0 and vt_detections > 0:
        key_indicators.append(
            f"VirusTotal: {vt_detections}/{vt_total} engines flagged this file")
    if packer_results:
        key_indicators.append(
            f"Packer detected: {', '.join(p['name'] for p in packer_results)}")
    if blacklist_hits:
        kws = list({h["matched_keyword"] for h in blacklist_hits[:4]})
        key_indicators.append(f"Blacklisted keywords: {', '.join(kws)}")
    for flag in metadata_flags[:2]:
        key_indicators.append(flag)
    for flag in section_flags[:2]:
        key_indicators.append(flag)

    return {
        "score":              score,
        "risk_level":         risk_level,
        "verdict":            verdict_label,
        "icon":               icon,
        "action":             action,
        "primary_threat":     primary_threat,
        "primary_confidence": primary_conf,
        "key_indicators":     key_indicators
    }
