"""
report_exporter.py
Exports the full analysis bundle as JSON or plain text.
"""
import json, os, datetime

def _ts():
    return datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

def _safe(name):
    keep = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-."
    return "".join(c if c in keep else "_" for c in name)

def export_json(bundle, output_dir=None):
    try:
        ts    = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        base  = _safe(bundle.get("file_info",{}).get("file_name","unknown"))
        fname = f"pe_report_{base}_{ts}.json"
        path  = os.path.join(output_dir, fname) if output_dir else fname
        if output_dir:
            os.makedirs(output_dir, exist_ok=True)
        report = {
            "report_metadata": {"tool": "PE Threat Analyser v2.0",
                                "generated": _ts()},
            "verdict":         bundle.get("verdict",     {}),
            "file_info":       bundle.get("file_info",   {}),
            "hashes":          bundle.get("hashes",      {}),
            "signature":       bundle.get("signature",   {}),
            "virustotal":      bundle.get("virustotal",  {}),
            "classification":  bundle.get("classification", []),
            "imports_categorised":   bundle.get("imports_categorised",   {}),
            "imports_uncategorised": bundle.get("imports_uncategorised", []),
            "sections":        bundle.get("sections",    []),
            "packers":         bundle.get("packers",     []),
            "overlay":         bundle.get("overlay",     {}),
            "strings":         bundle.get("strings",     {}),
            "behaviour_summary": bundle.get("behaviour_summary", []),
        }
        with open(path, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2, default=str)
        return path
    except Exception as e:
        return f"ERROR: {e}"

def export_txt(bundle, output_dir=None):
    try:
        ts    = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        base  = _safe(bundle.get("file_info",{}).get("file_name","unknown"))
        fname = f"pe_report_{base}_{ts}.txt"
        path  = os.path.join(output_dir, fname) if output_dir else fname
        if output_dir:
            os.makedirs(output_dir, exist_ok=True)

        lines = []
        def h1(t): lines.extend(["="*70, f"  {t}", "="*70])
        def h2(t): lines.extend(["", f"── {t} " + "─"*max(0,64-len(t))])
        def kv(k,v): lines.append(f"  {k:<28} {v}")

        h1("PE THREAT ANALYSER — ANALYSIS REPORT")
        lines.append(f"  Generated : {_ts()}")

        v  = bundle.get("verdict",{})
        h2("VERDICT")
        kv("Verdict",       v.get("verdict","N/A"))
        kv("Risk Level",    v.get("risk_level","N/A"))
        kv("Score",         f"{v.get('score',0)} / 100")
        kv("Primary Threat",v.get("primary_threat","None"))
        lines.append(f"\n  Recommended Action:\n  {v.get('action','')}")

        fi = bundle.get("file_info",{})
        h2("FILE INFORMATION")
        kv("File Name",     fi.get("file_name",""))
        kv("Size",          f"{fi.get('file_size_kb','')} KB")
        kv("Architecture",  fi.get("machine_type",""))
        kv("Compile Time",  fi.get("compile_time",""))
        kv("Entry Point",   fi.get("entry_point",""))
        kv("Subsystem",     fi.get("subsystem",""))
        sf = fi.get("security_features",[])
        kv("Mitigations",   ", ".join(sf) if sf else "NONE")

        h2("HASHES")
        h = bundle.get("hashes",{})
        kv("MD5",    h.get("md5",""))
        kv("SHA1",   h.get("sha1",""))
        kv("SHA256", h.get("sha256",""))

        h2("DIGITAL SIGNATURE")
        sig = bundle.get("signature",{})
        kv("Status", f"{sig.get('icon','')} {sig.get('label','')}")

        h2("VIRUSTOTAL")
        vt = bundle.get("virustotal",{})
        if vt and not vt.get("error"):
            kv("Detections",
               f"{vt.get('positives',0)} / {vt.get('total',0)}")
            kv("Scan Date",  vt.get("scan_date",""))
        else:
            lines.append(f"  {vt.get('error','Not checked.')}")

        h2("MALWARE CLASSIFICATION")
        cls = bundle.get("classification",[])
        if cls:
            for item in cls:
                mt = item[0] if isinstance(item,tuple) else item.get("type","")
                d  = item[1] if isinstance(item,tuple) else item
                c  = d.get("confidence",0) if isinstance(d,dict) else 0
                s  = d.get("severity","")  if isinstance(d,dict) else ""
                lines.append(f"  {mt:<30} {c}% confidence  [{s}]")
        else:
            lines.append("  No specific type matched.")

        h2("SECTIONS")
        secs = bundle.get("sections",[])
        lines.append(f"  {'Name':<14} {'Entropy':>9}  {'RWX':<5}  Risk")
        lines.append("  " + "─"*44)
        for s in secs:
            rwx = (("R" if s.get("readable") else "-") +
                   ("W" if s.get("writable")  else "-") +
                   ("X" if s.get("executable") else "-"))
            lines.append(f"  {s['name']:<14} {s.get('entropy',0):>9.4f}  "
                         f"{rwx:<5}  {s.get('risk','')}")

        h2("SUSPICIOUS STRINGS")
        sr = bundle.get("strings",{})
        pm = sr.get("pattern_matches",{})
        bh = sr.get("blacklist_hits",[])
        kv("Total strings",  str(sr.get("total_strings",0)))
        kv("Blacklist hits", str(len(bh)))
        for cat, found in pm.items():
            if found:
                lines.append(f"\n  {cat} ({len(found)}):")
                for s in found[:5]:
                    lines.append(f"    → {s[:80]}")

        h2("BEHAVIOUR SUMMARY")
        for b in bundle.get("behaviour_summary",[]):
            lines.append(f"  {b}")

        lines.extend(["","="*70,"  END OF REPORT","="*70])
        with open(path, "w", encoding="utf-8") as f:
            f.write("\n".join(lines))
        return path
    except Exception as e:
        return f"ERROR: {e}"

def export_report(bundle, output_dir=None, formats=("json","txt")):
    results = {}
    if "json" in formats:
        results["json"] = export_json(bundle, output_dir)
    if "txt" in formats:
        results["txt"]  = export_txt(bundle,  output_dir)
    return results
