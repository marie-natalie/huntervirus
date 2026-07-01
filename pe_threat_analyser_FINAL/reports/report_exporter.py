"""
report_exporter.py
------------------
Exports a complete analysis report to JSON or plain text (.txt).
Call export_report() after all analysis modules have run.

Usage:
    from reports.report_exporter import export_json, export_txt, export_report
"""

import json
import os
import datetime


# ─────────────────────────────────────────────────────────────────────────────
# HELPER
# ─────────────────────────────────────────────────────────────────────────────

def _timestamp():
    return datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _safe_filename(base):
    """Strip characters that are invalid in filenames."""
    keep = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-."
    return "".join(c if c in keep else "_" for c in base)


# ─────────────────────────────────────────────────────────────────────────────
# JSON EXPORT
# ─────────────────────────────────────────────────────────────────────────────

def export_json(analysis_bundle, output_dir=None):
    """
    Export the full analysis bundle as a structured JSON file.

    Parameters:
        analysis_bundle (dict): all analysis results combined (see export_report)
        output_dir (str):       folder to save in (defaults to current directory)

    Returns:
        str: path to the saved file, or error message
    """
    try:
        timestamp_str = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        file_base = _safe_filename(
            analysis_bundle.get("file_info", {}).get("file_name", "unknown")
        )
        filename = f"malware_report_{file_base}_{timestamp_str}.json"

        if output_dir:
            os.makedirs(output_dir, exist_ok=True)
            filepath = os.path.join(output_dir, filename)
        else:
            filepath = filename

        report = {
            "report_metadata": {
                "tool":        "PE Threat Analyser",
                "version":     "2.0",
                "generated":   _timestamp(),
                "file_analysed": analysis_bundle.get(
                    "file_info", {}
                ).get("file_path", "unknown")
            },
            "verdict":              analysis_bundle.get("verdict", {}),
            "file_info":            analysis_bundle.get("file_info", {}),
            "hashes":               analysis_bundle.get("hashes", {}),
            "pe_header":            analysis_bundle.get("pe_header", {}),
            "digital_signature":    analysis_bundle.get("signature", {}),
            "virustotal":           analysis_bundle.get("virustotal", {}),
            "malware_classification": analysis_bundle.get("classification", []),
            "imports_by_category":  analysis_bundle.get("imports_categorised", {}),
            "raw_imports":          analysis_bundle.get("raw_imports", []),
            "sections":             analysis_bundle.get("sections", []),
            "packer_detection":     analysis_bundle.get("packers", []),
            "overlay":              analysis_bundle.get("overlay", {}),
            "suspicious_strings":   analysis_bundle.get("strings", {}),
            "behaviour_summary":    analysis_bundle.get("behaviour_summary", [])
        }

        with open(filepath, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2, default=str)

        return filepath

    except Exception as e:
        return f"ERROR: Could not save JSON report — {e}"


# ─────────────────────────────────────────────────────────────────────────────
# PLAIN TEXT EXPORT
# ─────────────────────────────────────────────────────────────────────────────

def export_txt(analysis_bundle, output_dir=None):
    """
    Export the analysis as a human-readable plain text report.

    Parameters:
        analysis_bundle (dict): all analysis results combined
        output_dir (str):       folder to save in

    Returns:
        str: path to the saved file, or error message
    """
    try:
        timestamp_str = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        file_base = _safe_filename(
            analysis_bundle.get("file_info", {}).get("file_name", "unknown")
        )
        filename = f"malware_report_{file_base}_{timestamp_str}.txt"

        if output_dir:
            os.makedirs(output_dir, exist_ok=True)
            filepath = os.path.join(output_dir, filename)
        else:
            filepath = filename

        lines = []

        def h1(title):
            lines.append("=" * 70)
            lines.append(f"  {title}")
            lines.append("=" * 70)

        def h2(title):
            lines.append("")
            lines.append(f"── {title} " + "─" * max(0, 66 - len(title)))

        def row(label, value):
            lines.append(f"  {label:<30} {value}")

        # ── Cover ──────────────────────────────────────────────────────────
        h1("PE THREAT ANALYSER — ANALYSIS REPORT")
        lines.append(f"  Generated : {_timestamp()}")
        lines.append(f"  Tool      : PE Threat Analyser v2.0")
        lines.append("")

        # ── Verdict ────────────────────────────────────────────────────────
        v = analysis_bundle.get("verdict", {})
        h2("OVERALL VERDICT")
        row("Verdict",        v.get("verdict", "N/A"))
        row("Risk Level",     v.get("risk_level", "N/A"))
        row("Score",          f"{v.get('score', 0)} / 100")
        row("Primary Threat", v.get("primary_threat", "None identified"))
        if v.get("primary_confidence"):
            row("Confidence",
                f"{v['primary_confidence']}%")
        lines.append("")
        lines.append(f"  Recommended Action:")
        lines.append(f"  {v.get('action', '')}")

        # ── File info ──────────────────────────────────────────────────────
        fi = analysis_bundle.get("file_info", {})
        h2("FILE INFORMATION")
        row("File Name",      fi.get("file_name", "N/A"))
        row("File Path",      fi.get("file_path", "N/A"))
        row("File Size",      f"{fi.get('file_size_kb', 'N/A')} KB "
                              f"({fi.get('file_size_b', 'N/A')} bytes)")
        row("Architecture",   fi.get("machine_type", "N/A"))
        row("Subsystem",      fi.get("subsystem", "N/A"))
        row("Compile Time",   fi.get("compile_time", "N/A"))
        row("Entry Point",    fi.get("entry_point", "N/A"))
        row("Is DLL",         str(fi.get("is_dll", False)))
        row("Sections Count", str(fi.get("number_of_sections", "N/A")))
        sec_features = fi.get("security_features", [])
        row("Security Mitigations",
            ", ".join(sec_features) if sec_features else "NONE")

        # ── Hashes ─────────────────────────────────────────────────────────
        h = analysis_bundle.get("hashes", {})
        h2("FILE HASHES")
        row("MD5",    h.get("md5",    "N/A"))
        row("SHA1",   h.get("sha1",   "N/A"))
        row("SHA256", h.get("sha256", "N/A"))

        # ── Digital signature ──────────────────────────────────────────────
        sig = analysis_bundle.get("signature", {})
        h2("DIGITAL SIGNATURE")
        row("Status",  sig.get("label",  "N/A"))
        row("Signer",  sig.get("signer", "N/A"))
        row("Risk",    sig.get("risk",   "N/A"))

        # ── VirusTotal ─────────────────────────────────────────────────────
        vt = analysis_bundle.get("virustotal", {})
        h2("VIRUSTOTAL RESULTS")
        if vt:
            row("Detections",
                f"{vt.get('positives', 0)} / {vt.get('total', 0)}")
            row("Scan Date", vt.get("scan_date", "N/A"))
            row("Permalink", vt.get("permalink", "N/A"))
        else:
            lines.append("  Not checked or API key not configured.")

        # ── Malware classification ─────────────────────────────────────────
        cls = analysis_bundle.get("classification", [])
        h2("MALWARE CLASSIFICATION")
        if cls:
            for item in cls:
                mtype = item[0] if isinstance(item, tuple) else item.get("type", "")
                data  = item[1] if isinstance(item, tuple) else item
                conf  = data.get("confidence", 0) if isinstance(data, dict) else 0
                sev   = data.get("severity",   "") if isinstance(data, dict) else ""
                desc  = data.get("description","") if isinstance(data, dict) else ""
                lines.append(
                    f"  {mtype:<30} Confidence: {conf}%   Severity: {sev}"
                )
                lines.append(f"    → {desc}")
        else:
            lines.append("  No specific malware type identified.")

        # ── Imports by category ────────────────────────────────────────────
        cats = analysis_bundle.get("imports_categorised", {})
        h2("IMPORT API CATEGORIES")
        if cats:
            for category, data in cats.items():
                risk  = data.get("risk", "")
                count = data.get("count", len(data.get("apis", [])))
                lines.append(f"  [{risk}] {category} ({count} APIs)")
                lines.append(f"    {data.get('description', '')}")
                for api in data.get("apis", [])[:8]:
                    lines.append(f"      • {api}")
                if count > 8:
                    lines.append(f"      ... and {count - 8} more")
        else:
            lines.append("  No categorised imports found.")

        # ── Sections ──────────────────────────────────────────────────────
        sections = analysis_bundle.get("sections", [])
        h2("PE SECTIONS")
        if sections:
            lines.append(
                f"  {'Name':<14} {'Raw KB':>8} {'Virt KB':>8} "
                f"{'Entropy':>8}  {'Risk':<8}  Flags"
            )
            lines.append("  " + "-" * 66)
            for s in sections:
                flag_str = "; ".join(s.get("flags", []))[:40]
                lines.append(
                    f"  {s['name']:<14} "
                    f"{s.get('raw_size_kb', 0):>8.1f} "
                    f"{s.get('virtual_size_kb', 0):>8.1f} "
                    f"{s.get('entropy', 0):>8.4f}  "
                    f"{s.get('risk', ''):<8}  {flag_str}"
                )

        # ── Packer detection ───────────────────────────────────────────────
        packers = analysis_bundle.get("packers", [])
        h2("PACKER / PROTECTOR DETECTION")
        if packers:
            for p in packers:
                row(p.get("name", "Unknown"),
                    p.get("evidence", ""))
                lines.append(f"    Description: {p.get('description', '')}")
        else:
            lines.append("  No known packers detected.")

        # ── Overlay ────────────────────────────────────────────────────────
        overlay = analysis_bundle.get("overlay", {})
        h2("OVERLAY DETECTION")
        if overlay.get("has_overlay"):
            lines.append(f"  {overlay.get('flag', 'Overlay detected')}")
        else:
            lines.append("  No overlay detected.")

        # ── Suspicious strings ─────────────────────────────────────────────
        strings = analysis_bundle.get("strings", {})
        pm = strings.get("pattern_matches", {})
        bh = strings.get("blacklist_hits", [])
        h2("SUSPICIOUS STRINGS")
        row("Total strings found",  str(strings.get("total_strings", 0)))
        row("Unique strings",       str(strings.get("unique_strings", 0)))
        row("Blacklist keyword hits",str(len(bh)))
        lines.append("")

        for category, found_strings in pm.items():
            if found_strings:
                lines.append(f"  {category} ({len(found_strings)} found):")
                for s in found_strings[:5]:
                    lines.append(f"    → {s[:80]}")
                if len(found_strings) > 5:
                    lines.append(
                        f"    ... and {len(found_strings) - 5} more"
                    )
                lines.append("")

        if bh:
            lines.append("  Blacklisted Keywords:")
            for hit in bh[:10]:
                lines.append(
                    f"    ⚠ Keyword '{hit['matched_keyword']}' "
                    f"found in: \"{hit['string'][:60]}...\""
                )

        # ── Behaviour summary ──────────────────────────────────────────────
        behaviour = analysis_bundle.get("behaviour_summary", [])
        h2("BEHAVIOUR SUMMARY")
        if behaviour:
            for b in behaviour:
                lines.append(f"  {b}")
        else:
            lines.append("  No behaviour indicators extracted.")

        # ── Metadata flags ─────────────────────────────────────────────────
        meta_flags = fi.get("flags", [])
        if meta_flags:
            h2("HEADER ANOMALY FLAGS")
            for flag in meta_flags:
                lines.append(f"  ⚠ {flag}")

        # ── Footer ─────────────────────────────────────────────────────────
        lines.append("")
        lines.append("=" * 70)
        lines.append("  END OF REPORT — PE Threat Analyser v2.0")
        lines.append("=" * 70)

        with open(filepath, "w", encoding="utf-8") as f:
            f.write("\n".join(lines))

        return filepath

    except Exception as e:
        return f"ERROR: Could not save text report — {e}"


# ─────────────────────────────────────────────────────────────────────────────
# COMBINED EXPORT
# ─────────────────────────────────────────────────────────────────────────────

def export_report(analysis_bundle, output_dir=None, formats=("json", "txt")):
    """
    Export the analysis in one or more formats.

    Parameters:
        analysis_bundle (dict): all analysis results
        output_dir (str):       output folder (None = current directory)
        formats (tuple):        which formats to export ("json", "txt")

    Returns:
        dict: {format: saved_path_or_error}
    """
    results = {}

    if "json" in formats:
        results["json"] = export_json(analysis_bundle, output_dir)

    if "txt" in formats:
        results["txt"] = export_txt(analysis_bundle, output_dir)

    return results
