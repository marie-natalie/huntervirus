"""
enhanced_gui.py
---------------
PE Threat Analyser v2.0 — Complete tabbed GUI.

Tabs:
  1. Overview    — verdict banner, file info, hashes, signature, packer, classification
  2. Imports     — APIs grouped by behaviour category
  3. Sections    — per-section entropy, flags, packer detection
  4. Strings     — suspicious URLs, IPs, commands, blacklist hits
  5. VirusTotal  — detection results from VT API
  6. Report      — export JSON / TXT

Integrates:
    analysis/analyser.py          — rules.json scoring + VirusTotal
    analysis/malware_classifier.py
    analysis/section_analyser.py
    analysis/string_extractor.py
    analysis/pe_metadata.py
    analysis/verdict_engine.py
    reports/report_exporter.py
"""

import tkinter as tk
from tkinter import ttk, filedialog, messagebox, scrolledtext
import threading
import os
import pefile

# ── All analysis modules ───────────────────────────────────────────────────
from analysis.analyser import (
    query_virustotal,
    score_imports_from_rules,
    check_sections_from_rules,
    get_verdict_from_rules
)
from analysis.malware_classifier import (
    classify_from_imports,
    categorise_imports,
    get_behaviour_summary
)
from analysis.section_analyser import (
    analyse_sections,
    detect_packer,
    check_overlay,
    get_sections_risk_summary
)
from analysis.string_extractor import (
    extract_strings,
    get_strings_risk_score
)
from analysis.pe_metadata import (
    extract_metadata,
    compute_hashes,
    check_signature
)
from analysis.verdict_engine import (
    calculate_score,
    generate_verdict
)
from reports.report_exporter import export_report

# ─────────────────────────────────────────────────────────────────────────────
# COLOUR PALETTE
# ─────────────────────────────────────────────────────────────────────────────

BG_DARK      = "#1E1E2E"
BG_PANEL     = "#2A2A3E"
BG_TAB       = "#252535"
ACCENT_BLUE  = "#4FC3F7"
ACCENT_GREEN = "#00E676"
ACCENT_RED   = "#FF5252"
ACCENT_AMBER = "#FFB300"
TEXT_WHITE   = "#FFFFFF"
TEXT_GREY    = "#AAAAAA"
TEXT_DIM     = "#666680"

RISK_COLORS = {
    "CRITICAL": "#FF0000",
    "HIGH":     "#FF4500",
    "MEDIUM":   "#FFA500",
    "LOW":      "#FFDD00",
    "CLEAN":    "#00AA00",
    "NORMAL":   "#00AA00",
    "UNKNOWN":  "#888888"
}


# ─────────────────────────────────────────────────────────────────────────────
# WIDGET HELPERS
# ─────────────────────────────────────────────────────────────────────────────

def make_scrolled_text(parent, height=20):
    st = scrolledtext.ScrolledText(
        parent, height=height,
        bg=BG_PANEL, fg=TEXT_WHITE,
        insertbackground=TEXT_WHITE,
        font=("Consolas", 10),
        wrap=tk.WORD, relief=tk.FLAT, borderwidth=0
    )
    st.config(state=tk.DISABLED)
    return st


def write_to_text(widget, lines):
    widget.config(state=tk.NORMAL)
    widget.delete("1.0", tk.END)
    for item in lines:
        if isinstance(item, tuple):
            widget.insert(tk.END, item[0], item[1])
        else:
            widget.insert(tk.END, str(item) + "\n")
    widget.config(state=tk.DISABLED)


def section_label(parent, text, fg=ACCENT_BLUE):
    tk.Label(
        parent, text=text, bg=BG_PANEL, fg=fg,
        font=("Segoe UI", 10, "bold"), anchor="w"
    ).pack(fill=tk.X, padx=8, pady=(12, 2))


def info_row(parent, label, value, value_color=TEXT_WHITE):
    frame = tk.Frame(parent, bg=BG_PANEL)
    frame.pack(fill=tk.X, padx=10, pady=1)
    tk.Label(
        frame, text=f"{label}:", bg=BG_PANEL, fg=TEXT_GREY,
        font=("Segoe UI", 9), width=26, anchor="w"
    ).pack(side=tk.LEFT)
    tk.Label(
        frame, text=str(value), bg=BG_PANEL, fg=value_color,
        font=("Consolas", 9), anchor="w",
        wraplength=540, justify=tk.LEFT
    ).pack(side=tk.LEFT, fill=tk.X, expand=True)


def configure_tags(widget):
    widget.tag_configure("heading",
        foreground=ACCENT_BLUE, font=("Segoe UI", 10, "bold"))
    widget.tag_configure("subheading",
        foreground=ACCENT_BLUE, font=("Segoe UI", 9, "bold"))
    widget.tag_configure("normal",   foreground=TEXT_WHITE)
    widget.tag_configure("dim",      foreground=TEXT_GREY)
    widget.tag_configure("ok",       foreground=ACCENT_GREEN)
    widget.tag_configure("warning",  foreground=ACCENT_AMBER)
    widget.tag_configure("critical",
        foreground=ACCENT_RED, font=("Consolas", 10, "bold"))
    widget.tag_configure("high",     foreground="#FF4500")
    widget.tag_configure("medium",   foreground=ACCENT_AMBER)
    widget.tag_configure("low",      foreground="#FFDD00")
    widget.tag_configure("indicator",foreground=ACCENT_AMBER)
    widget.tag_configure("verdict_header",
        foreground=TEXT_WHITE, font=("Segoe UI", 12, "bold"))
    widget.tag_configure("classification",
        foreground=TEXT_WHITE, font=("Consolas", 9))


def risk_tag(risk):
    return {
        "CRITICAL": "critical",
        "HIGH":     "high",
        "MEDIUM":   "medium",
        "LOW":      "low",
        "NORMAL":   "ok",
        "CLEAN":    "ok"
    }.get(risk, "normal")


# ─────────────────────────────────────────────────────────────────────────────
# MAIN APPLICATION CLASS
# ─────────────────────────────────────────────────────────────────────────────

class EnhancedPEAnalyserGUI:

    def __init__(self, root):
        self.root = root
        self.root.title("PE Threat Analyser v2.0")
        self.root.geometry("1150x820")
        self.root.configure(bg=BG_DARK)
        self.root.resizable(True, True)

        self.file_path       = tk.StringVar()
        self.analysis_bundle = {}

        self._build_title_bar()
        self._build_file_bar()
        self._build_verdict_banner()
        self._build_tabs()
        self._build_status_bar()

    # ── Layout ────────────────────────────────────────────────────────────

    def _build_title_bar(self):
        bar = tk.Frame(self.root, bg="#13132A", height=50)
        bar.pack(fill=tk.X)
        tk.Label(
            bar, text="🛡  PE Threat Analyser  v2.0",
            bg="#13132A", fg=ACCENT_BLUE,
            font=("Segoe UI", 14, "bold"), pady=10
        ).pack(side=tk.LEFT, padx=15)
        tk.Label(
            bar, text="Static Malware Feature Extraction & Classification",
            bg="#13132A", fg=TEXT_DIM, font=("Segoe UI", 9)
        ).pack(side=tk.LEFT)

    def _build_file_bar(self):
        bar = tk.Frame(self.root, bg=BG_DARK, pady=8)
        bar.pack(fill=tk.X, padx=10)

        tk.Label(bar, text="File:", bg=BG_DARK, fg=TEXT_GREY,
                 font=("Segoe UI", 9)).pack(side=tk.LEFT)

        tk.Entry(
            bar, textvariable=self.file_path,
            bg=BG_PANEL, fg=TEXT_WHITE,
            insertbackground=TEXT_WHITE,
            font=("Consolas", 9), relief=tk.FLAT, width=62
        ).pack(side=tk.LEFT, padx=6, ipady=4)

        def btn(parent, text, cmd, bg=ACCENT_BLUE, fg="#000000"):
            return tk.Button(
                parent, text=text, command=cmd,
                bg=bg, fg=fg,
                font=("Segoe UI", 9, "bold"),
                relief=tk.FLAT, padx=12, pady=4, cursor="hand2"
            )

        btn(bar, "Browse", self._browse_file).pack(side=tk.LEFT, padx=4)

        self.analyse_btn = btn(
            bar, "▶  Analyse", self._start_analysis,
            bg=ACCENT_GREEN
        )
        self.analyse_btn.pack(side=tk.LEFT, padx=4)

        btn(
            bar, "Export Report", self._export_report,
            bg="#444466", fg=TEXT_WHITE
        ).pack(side=tk.LEFT, padx=4)

        btn(
            bar, "Clear", self._clear_all,
            bg="#333355", fg=TEXT_GREY
        ).pack(side=tk.LEFT, padx=4)

    def _build_verdict_banner(self):
        self.banner = tk.Frame(self.root, bg="#13132A", pady=8)
        self.banner.pack(fill=tk.X, padx=10)

        self.lbl_verdict = tk.Label(
            self.banner, text="No file analysed yet",
            bg="#13132A", fg=TEXT_GREY,
            font=("Segoe UI", 11, "bold")
        )
        self.lbl_verdict.pack(side=tk.LEFT, padx=15)

        self.lbl_score = tk.Label(
            self.banner, text="",
            bg="#13132A", fg=TEXT_GREY, font=("Segoe UI", 10)
        )
        self.lbl_score.pack(side=tk.LEFT, padx=10)

        self.lbl_threat = tk.Label(
            self.banner, text="",
            bg="#13132A", fg=TEXT_GREY, font=("Segoe UI", 10)
        )
        self.lbl_threat.pack(side=tk.LEFT, padx=10)

        self.progress = ttk.Progressbar(
            self.banner, mode="indeterminate", length=180
        )

    def _build_tabs(self):
        style = ttk.Style()
        style.theme_use("clam")
        style.configure("Dark.TNotebook",
            background=BG_DARK, borderwidth=0)
        style.configure("Dark.TNotebook.Tab",
            background=BG_TAB, foreground=TEXT_GREY,
            padding=[12, 5], font=("Segoe UI", 9, "bold"))
        style.map("Dark.TNotebook.Tab",
            background=[("selected", BG_PANEL)],
            foreground=[("selected", ACCENT_BLUE)])

        self.notebook = ttk.Notebook(self.root, style="Dark.TNotebook")
        self.notebook.pack(fill=tk.BOTH, expand=True, padx=10, pady=(0, 5))

        self.tab_overview = tk.Frame(self.notebook, bg=BG_PANEL)
        self.tab_imports  = tk.Frame(self.notebook, bg=BG_PANEL)
        self.tab_sections = tk.Frame(self.notebook, bg=BG_PANEL)
        self.tab_strings  = tk.Frame(self.notebook, bg=BG_PANEL)
        self.tab_vt       = tk.Frame(self.notebook, bg=BG_PANEL)
        self.tab_report   = tk.Frame(self.notebook, bg=BG_PANEL)

        self.notebook.add(self.tab_overview, text="🔍  Overview")
        self.notebook.add(self.tab_imports,  text="📦  Imports")
        self.notebook.add(self.tab_sections, text="📂  Sections")
        self.notebook.add(self.tab_strings,  text="🔤  Strings")
        self.notebook.add(self.tab_vt,       text="🌐  VirusTotal")
        self.notebook.add(self.tab_report,   text="📄  Report")

        self._build_tab_overview()
        self._build_tab_imports()
        self._build_tab_sections()
        self._build_tab_strings()
        self._build_tab_virustotal()
        self._build_tab_report()

    def _build_status_bar(self):
        self.status_var = tk.StringVar(
            value="Ready — browse for a PE file to begin"
        )
        bar = tk.Frame(self.root, bg="#13132A", height=24)
        bar.pack(fill=tk.X, side=tk.BOTTOM)
        tk.Label(
            bar, textvariable=self.status_var,
            bg="#13132A", fg=TEXT_DIM,
            font=("Segoe UI", 8), anchor="w"
        ).pack(side=tk.LEFT, padx=10)

    # ── Tab builders ──────────────────────────────────────────────────────

    def _build_tab_overview(self):
        canvas = tk.Canvas(self.tab_overview, bg=BG_PANEL,
                           highlightthickness=0)
        sb = ttk.Scrollbar(self.tab_overview, orient="vertical",
                           command=canvas.yview)
        self.overview_inner = tk.Frame(canvas, bg=BG_PANEL)
        self.overview_inner.bind(
            "<Configure>",
            lambda e: canvas.configure(
                scrollregion=canvas.bbox("all"))
        )
        canvas.create_window((0, 0), window=self.overview_inner,
                             anchor="nw")
        canvas.configure(yscrollcommand=sb.set)
        canvas.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        sb.pack(side=tk.RIGHT, fill=tk.Y)

        # Mouse-wheel scrolling
        def _on_mousewheel(event):
            canvas.yview_scroll(int(-1 * (event.delta / 120)), "units")
        canvas.bind_all("<MouseWheel>", _on_mousewheel)

    def _build_tab_imports(self):
        self.txt_imports = make_scrolled_text(self.tab_imports, height=42)
        self.txt_imports.pack(fill=tk.BOTH, expand=True, padx=6, pady=6)
        configure_tags(self.txt_imports)

    def _build_tab_sections(self):
        self.txt_sections = make_scrolled_text(self.tab_sections, height=42)
        self.txt_sections.pack(fill=tk.BOTH, expand=True, padx=6, pady=6)
        configure_tags(self.txt_sections)

    def _build_tab_strings(self):
        self.txt_strings = make_scrolled_text(self.tab_strings, height=42)
        self.txt_strings.pack(fill=tk.BOTH, expand=True, padx=6, pady=6)
        configure_tags(self.txt_strings)

    def _build_tab_virustotal(self):
        self.txt_vt = make_scrolled_text(self.tab_vt, height=42)
        self.txt_vt.pack(fill=tk.BOTH, expand=True, padx=6, pady=6)
        configure_tags(self.txt_vt)

    def _build_tab_report(self):
        pad = tk.Frame(self.tab_report, bg=BG_PANEL)
        pad.pack(fill=tk.BOTH, expand=True, padx=24, pady=24)

        tk.Label(pad, text="Export Analysis Report",
                 bg=BG_PANEL, fg=ACCENT_BLUE,
                 font=("Segoe UI", 13, "bold")
                 ).pack(anchor="w", pady=(0, 8))

        tk.Label(
            pad,
            text=(
                "Export the complete analysis as a structured file.\n"
                "JSON is machine-readable (structured data).\n"
                "TXT is a human-readable summary report."
            ),
            bg=BG_PANEL, fg=TEXT_GREY,
            font=("Segoe UI", 9), justify=tk.LEFT
        ).pack(anchor="w", pady=(0, 20))

        bf = tk.Frame(pad, bg=BG_PANEL)
        bf.pack(anchor="w")

        def ebtn(text, cmd, bg=ACCENT_BLUE, fg="#000000"):
            tk.Button(
                bf, text=text, command=cmd,
                bg=bg, fg=fg,
                font=("Segoe UI", 10, "bold"),
                relief=tk.FLAT, padx=16, pady=8, cursor="hand2"
            ).pack(side=tk.LEFT, padx=(0, 10))

        ebtn("💾  Export JSON", lambda: self._export_report("json"))
        ebtn("📄  Export TXT",  lambda: self._export_report("txt"),
             bg="#444466", fg=TEXT_WHITE)
        ebtn("📦  Export Both", lambda: self._export_report("both"),
             bg="#444466", fg=TEXT_WHITE)

        self.lbl_export_status = tk.Label(
            pad, text="", bg=BG_PANEL, fg=ACCENT_GREEN,
            font=("Segoe UI", 9)
        )
        self.lbl_export_status.pack(anchor="w", pady=(20, 0))

    # ── Tab populators ────────────────────────────────────────────────────

    def _populate_overview(self, bundle):
        for w in self.overview_inner.winfo_children():
            w.destroy()

        v       = bundle.get("verdict", {})
        fi      = bundle.get("file_info", {})
        h       = bundle.get("hashes", {})
        sig     = bundle.get("signature", {})
        cls     = bundle.get("classification", [])
        packers = bundle.get("packers", [])
        overlay = bundle.get("overlay", {})
        behav   = bundle.get("behaviour_summary", [])
        rules_r = bundle.get("rules_result", {})

        # ── Verdict banner ────────────────────────────────────────────────
        vcolor = RISK_COLORS.get(v.get("risk_level", "UNKNOWN"), "#888")
        vbox = tk.Frame(self.overview_inner, bg=vcolor, padx=14, pady=10)
        vbox.pack(fill=tk.X, padx=10, pady=(10, 6))
        tk.Label(
            vbox,
            text=(f"{v.get('icon','')}  {v.get('verdict','')}   "
                  f"Risk: {v.get('risk_level','')}   "
                  f"Score: {v.get('score',0)}/100"),
            bg=vcolor, fg="white",
            font=("Segoe UI", 13, "bold")
        ).pack(anchor="w")
        tk.Label(
            vbox, text=v.get("action", ""),
            bg=vcolor, fg="white",
            font=("Segoe UI", 9),
            wraplength=900, justify=tk.LEFT
        ).pack(anchor="w", pady=(4, 0))

        # Rules-based score (your original logic)
        if rules_r:
            rs = rules_r.get("total_score", 0)
            rl = rules_r.get("rules_verdict", "")
            tk.Label(
                self.overview_inner,
                text=f"  Rules.json score: {rs}  →  {rl}",
                bg=BG_PANEL, fg=TEXT_GREY,
                font=("Segoe UI", 8), anchor="w"
            ).pack(anchor="w", padx=10, pady=(2, 0))

        # ── File Info ─────────────────────────────────────────────────────
        section_label(self.overview_inner, "FILE INFORMATION")
        info_row(self.overview_inner, "File Name",    fi.get("file_name","N/A"))
        info_row(self.overview_inner, "File Size",
                 f"{fi.get('file_size_kb','N/A')} KB "
                 f"({fi.get('file_size_b','N/A')} bytes)")
        info_row(self.overview_inner, "Architecture", fi.get("machine_type","N/A"))
        info_row(self.overview_inner, "Subsystem",    fi.get("subsystem","N/A"))
        info_row(
            self.overview_inner, "Compile Time",
            fi.get("compile_time","N/A"),
            ACCENT_AMBER if fi.get("flags") else TEXT_WHITE
        )
        info_row(self.overview_inner, "Entry Point",  fi.get("entry_point","N/A"))
        info_row(self.overview_inner, "Entry Section",
                 fi.get("entry_point_section","N/A"))
        info_row(self.overview_inner, "Linker Version",
                 fi.get("linker_version","N/A"))
        info_row(self.overview_inner, "Is DLL",
                 "Yes" if fi.get("is_dll") else "No")
        info_row(self.overview_inner, "Number of Sections",
                 str(fi.get("number_of_sections","N/A")))
        sf = fi.get("security_features", [])
        info_row(
            self.overview_inner, "Security Mitigations",
            ", ".join(sf) if sf else "NONE — compiled without ASLR/DEP/CFG",
            ACCENT_RED if not sf else ACCENT_GREEN
        )

        # ── Hashes ────────────────────────────────────────────────────────
        section_label(self.overview_inner, "FILE HASHES")
        info_row(self.overview_inner, "MD5",    h.get("md5","N/A"))
        info_row(self.overview_inner, "SHA1",   h.get("sha1","N/A"))
        info_row(self.overview_inner, "SHA256", h.get("sha256","N/A"))

        # ── Digital Signature ─────────────────────────────────────────────
        section_label(self.overview_inner, "DIGITAL SIGNATURE")
        sc = RISK_COLORS.get(sig.get("risk","UNKNOWN"), "#888")
        info_row(
            self.overview_inner, "Status",
            f"{sig.get('icon','')} {sig.get('label','N/A')}", sc
        )
        if sig.get("signer") and sig.get("signer") not in ("N/A",""):
            info_row(self.overview_inner, "Signed By", sig.get("signer",""))

        # ── Packer ────────────────────────────────────────────────────────
        section_label(self.overview_inner, "PACKER / PROTECTOR DETECTION")
        if packers:
            for p in packers:
                info_row(self.overview_inner,
                         p.get("name",""), p.get("evidence",""), ACCENT_RED)
                tk.Label(
                    self.overview_inner,
                    text=f"      {p.get('description','')}",
                    bg=BG_PANEL, fg=TEXT_GREY,
                    font=("Segoe UI", 8), anchor="w"
                ).pack(anchor="w", padx=10)
        else:
            info_row(self.overview_inner, "Result",
                     "No known packers detected", ACCENT_GREEN)

        if overlay.get("has_overlay"):
            section_label(self.overview_inner,
                          "⚠  OVERLAY DETECTED", ACCENT_AMBER)
            tk.Label(
                self.overview_inner,
                text=f"  {overlay.get('flag','')}",
                bg=BG_PANEL, fg=ACCENT_AMBER,
                font=("Segoe UI", 9), wraplength=860,
                justify=tk.LEFT, anchor="w"
            ).pack(anchor="w", padx=10, pady=4)

        # ── Malware Classification ────────────────────────────────────────
        section_label(self.overview_inner, "MALWARE CLASSIFICATION")
        if cls:
            for item in cls[:7]:
                mtype = item[0] if isinstance(item, tuple) else item.get("type","")
                data  = item[1] if isinstance(item, tuple) else item
                conf  = data.get("confidence", 0) if isinstance(data, dict) else 0
                sev   = data.get("severity",   "") if isinstance(data, dict) else ""
                desc  = data.get("description","") if isinstance(data, dict) else ""
                color = RISK_COLORS.get(sev, "#888")

                rf = tk.Frame(self.overview_inner, bg=BG_PANEL)
                rf.pack(fill=tk.X, padx=10, pady=3)

                tk.Label(rf, text=mtype, bg=BG_PANEL, fg=color,
                         font=("Segoe UI", 9, "bold"),
                         width=26, anchor="w").pack(side=tk.LEFT)

                bar_w  = 200
                filled = int((conf / 100) * bar_w)
                bc = tk.Canvas(rf, width=bar_w, height=14,
                               bg="#333355", highlightthickness=0)
                bc.pack(side=tk.LEFT, padx=4)
                bc.create_rectangle(0, 0, filled, 14, fill=color, outline="")

                tk.Label(rf, text=f"{conf}%  [{sev}]",
                         bg=BG_PANEL, fg=color,
                         font=("Consolas", 9)).pack(side=tk.LEFT, padx=4)

                tk.Label(rf, text=desc, bg=BG_PANEL, fg=TEXT_GREY,
                         font=("Segoe UI", 8),
                         wraplength=320, anchor="w").pack(
                    side=tk.LEFT, padx=6)
        else:
            info_row(self.overview_inner, "Result",
                     "No specific malware type matched from import signatures",
                     TEXT_GREY)

        # ── Behaviour Summary ─────────────────────────────────────────────
        if behav:
            section_label(self.overview_inner, "BEHAVIOUR SUMMARY")
            for b in behav:
                tk.Label(
                    self.overview_inner, text=b,
                    bg=BG_PANEL, fg=TEXT_WHITE,
                    font=("Segoe UI", 9), anchor="w"
                ).pack(anchor="w", padx=14, pady=1)

        # ── Header anomaly flags ──────────────────────────────────────────
        flags = fi.get("flags", [])
        if flags:
            section_label(self.overview_inner,
                          "HEADER ANOMALY FLAGS", ACCENT_RED)
            for flag in flags:
                tk.Label(
                    self.overview_inner,
                    text=f"  ⚠  {flag}",
                    bg=BG_PANEL, fg=ACCENT_AMBER,
                    font=("Segoe UI", 9),
                    wraplength=860, anchor="w"
                ).pack(anchor="w", padx=10, pady=2)

        # ── Key indicators ────────────────────────────────────────────────
        ki = v.get("key_indicators", [])
        if ki:
            section_label(self.overview_inner, "KEY INDICATORS")
            for ind in ki:
                tk.Label(
                    self.overview_inner,
                    text=f"  •  {ind}",
                    bg=BG_PANEL, fg=ACCENT_AMBER,
                    font=("Segoe UI", 9),
                    wraplength=860, anchor="w"
                ).pack(anchor="w", padx=10, pady=1)

    def _populate_imports(self, bundle):
        cats      = bundle.get("imports_categorised", {})
        uncats    = bundle.get("imports_uncategorised", [])
        rules_r   = bundle.get("rules_result", {})
        lines     = []

        lines.append(("IMPORT API ANALYSIS — Behaviour Categories\n\n",
                      "heading"))

        # Show rules.json category hits first
        rules_cats = rules_r.get("categories", {})
        if rules_cats:
            lines.append(("Rules.json Suspicious Import Matches\n",
                          "subheading"))
            for cat, data in rules_cats.items():
                lines.append((
                    f"  [{data['severity'].upper()}]  {cat}  "
                    f"(+{data['points']} pts)\n", "warning"))
                for api in data["matched"]:
                    lines.append((f"    • {api}\n", "normal"))
            lines.append(("\n", "normal"))

        if not cats and not uncats:
            lines.append((
                "No imports found — file may be packed or imports hidden.\n",
                "warning"))
        else:
            lines.append(("Behaviour Category Breakdown\n\n", "subheading"))
            for category, data in cats.items():
                rt   = risk_tag(data.get("risk","NORMAL"))
                cnt  = data.get("count", 0)
                desc = data.get("description","")
                apis = data.get("apis", [])

                lines.append((
                    f"[{data.get('risk','')}]  {category}  "
                    f"({cnt} APIs)\n", rt))
                lines.append((f"  {desc}\n", "dim"))
                for api in apis:
                    lines.append((f"    • {api}\n", "normal"))
                lines.append(("\n", "normal"))

            if uncats:
                lines.append(("UNCATEGORISED IMPORTS\n", "subheading"))
                for api in uncats[:60]:
                    lines.append((f"  • {api}\n", "dim"))
                if len(uncats) > 60:
                    lines.append(
                        (f"  ... and {len(uncats)-60} more\n", "dim"))

        write_to_text(self.txt_imports, lines)

    def _populate_sections(self, bundle):
        sections = bundle.get("sections", [])
        packers  = bundle.get("packers", [])
        overlay  = bundle.get("overlay", {})
        lines    = []

        lines.append(("PE SECTIONS ANALYSIS\n\n", "heading"))
        lines.append((
            f"  {'Name':<14} {'Raw KB':>8} {'Virt KB':>8} "
            f"{'Entropy':>9}  {'RWX':<5}  {'Risk':<10}  Description\n",
            "dim"))
        lines.append(("  " + "─" * 74 + "\n", "dim"))

        for s in sections:
            rt  = risk_tag(s.get("risk","NORMAL"))
            rwx = (("R" if s.get("readable") else "-") +
                   ("W" if s.get("writable") else "-") +
                   ("X" if s.get("executable") else "-"))
            lines.append((
                f"  {s['name']:<14} "
                f"{s.get('raw_size_kb',0):>8.1f} "
                f"{s.get('virtual_size_kb',0):>8.1f} "
                f"{s.get('entropy',0):>9.4f}  "
                f"{rwx:<5}  {s.get('risk',''):<10}  "
                f"{s.get('standard_desc','')}\n", rt))
            for flag in s.get("flags", []):
                lines.append((f"    ⚠  {flag}\n", "warning"))

        lines.append(("\n\nPACKER DETECTION\n", "heading"))
        if packers:
            for p in packers:
                lines.append((f"  ⚠  {p['name']}\n", "warning"))
                lines.append((f"     {p['description']}\n", "dim"))
                lines.append((f"     Evidence: {p['evidence']}\n\n", "dim"))
        else:
            lines.append(("  ✓ No known packers detected\n", "ok"))

        lines.append(("\nOVERLAY DETECTION\n", "heading"))
        if overlay.get("has_overlay"):
            lines.append((f"  ⚠  {overlay.get('flag','')}\n", "warning"))
        else:
            lines.append(("  ✓ No overlay detected\n", "ok"))

        write_to_text(self.txt_sections, lines)

    def _populate_strings(self, bundle):
        sr   = bundle.get("strings", {})
        pm   = sr.get("pattern_matches", {})
        bh   = sr.get("blacklist_hits", [])
        lines = []

        lines.append(("SUSPICIOUS STRING EXTRACTION\n\n", "heading"))
        lines.append((f"  Total strings extracted : "
                      f"{sr.get('total_strings',0)}\n", "normal"))
        lines.append((f"  Unique strings          : "
                      f"{sr.get('unique_strings',0)}\n", "normal"))
        lines.append((f"  Blacklist keyword hits  : {len(bh)}\n\n",
                      "warning" if bh else "normal"))

        for category, found in pm.items():
            if found:
                lines.append(
                    (f"{category}  ({len(found)} found)\n", "heading"))
                for s in found[:10]:
                    lines.append((f"  → {s[:110]}\n", "warning"))
                if len(found) > 10:
                    lines.append(
                        (f"  ... and {len(found)-10} more\n\n", "dim"))
                else:
                    lines.append(("\n", "normal"))

        if bh:
            lines.append(("BLACKLISTED KEYWORD MATCHES\n", "heading"))
            for hit in bh:
                lines.append((
                    f"  ⚠  Keyword: '{hit['matched_keyword']}'\n",
                    "warning"))
                lines.append((
                    f"     Found in: \"{hit['string'][:90]}\"\n\n",
                    "normal"))

        if not any(pm.values()) and not bh:
            lines.append(("  No suspicious strings detected.\n", "ok"))

        write_to_text(self.txt_strings, lines)

    def _populate_virustotal(self, bundle):
        vt    = bundle.get("virustotal", {})
        lines = []
        lines.append(("VIRUSTOTAL ANALYSIS RESULTS\n\n", "heading"))

        if vt.get("error"):
            lines.append((f"  {vt['error']}\n\n", "warning"))
            lines.append((
                "  To enable VirusTotal scanning:\n"
                "  Add your API key to rules.json:\n"
                "  { \"virustotal_api_key\": \"YOUR_KEY_HERE\" }\n\n"
                "  Get a free key at: https://www.virustotal.com\n",
                "dim"))
        elif not vt:
            lines.append(("  Not checked.\n", "dim"))
        else:
            pos   = vt.get("positives", 0)
            total = vt.get("total", 0)
            ratio = (pos / total * 100) if total > 0 else 0
            tag   = "warning" if pos > 0 else "ok"

            lines.append((
                f"  Detections : {pos} / {total} "
                f"({ratio:.1f}% detection rate)\n", tag))
            lines.append((f"  Scan Date  : {vt.get('scan_date','N/A')}\n",
                          "normal"))
            lines.append((f"  Permalink  : {vt.get('permalink','N/A')}\n\n",
                          "dim"))

            if vt.get("verbose_msg"):
                lines.append((f"  Note: {vt['verbose_msg']}\n\n", "dim"))

            scans = vt.get("scans", {})
            if scans:
                lines.append(("  Engine Results:\n", "subheading"))
                detected_engines = {
                    e: r for e, r in scans.items()
                    if r.get("detected")
                }
                clean_engines = {
                    e: r for e, r in scans.items()
                    if not r.get("detected")
                }
                for engine, result in sorted(detected_engines.items()):
                    lines.append((
                        f"  ⚠  {engine:<30} "
                        f"{result.get('result','')}\n", "warning"))
                lines.append(("\n", "normal"))
                for engine in sorted(clean_engines.keys())[:20]:
                    lines.append((
                        f"  ✓  {engine:<30} Clean\n", "ok"))
                if len(clean_engines) > 20:
                    lines.append((
                        f"  ... and {len(clean_engines)-20} more clean\n",
                        "dim"))

        write_to_text(self.txt_vt, lines)

    # ── Analysis Pipeline ─────────────────────────────────────────────────

    def _browse_file(self):
        path = filedialog.askopenfilename(
            title="Select PE File",
            filetypes=[
                ("PE Files", "*.exe *.dll *.sys *.drv *.scr"),
                ("All Files", "*.*")
            ]
        )
        if path:
            self.file_path.set(path)

    def _start_analysis(self):
        path = self.file_path.get().strip()
        if not path or not os.path.isfile(path):
            messagebox.showerror("Error",
                "Please select a valid PE file first.")
            return

        self.analyse_btn.config(state=tk.DISABLED)
        self.progress.pack(side=tk.RIGHT, padx=15)
        self.progress.start(10)
        self._set_status("Analysing — please wait...")

        threading.Thread(
            target=self._run_analysis,
            args=(path,), daemon=True
        ).start()

    def _run_analysis(self, path):
        try:
            bundle = {}

            self._set_status("Loading PE file...")
            pe = pefile.PE(path)

            self._set_status("Computing hashes...")
            bundle["hashes"] = compute_hashes(path)

            self._set_status("Extracting PE metadata...")
            bundle["file_info"] = extract_metadata(pe, path)

            self._set_status("Checking digital signature...")
            bundle["signature"] = check_signature(path)

            self._set_status("Analysing sections...")
            bundle["sections"] = analyse_sections(pe)
            bundle["packers"]  = detect_packer(pe)
            bundle["overlay"]  = check_overlay(pe, path)

            self._set_status("Categorising imports...")
            raw_imports = []
            if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
                for entry in pe.DIRECTORY_ENTRY_IMPORT:
                    for imp in entry.imports:
                        if imp.name:
                            raw_imports.append(
                                imp.name.decode(errors="ignore"))
            bundle["raw_imports"] = raw_imports

            cats, uncats = categorise_imports(raw_imports)
            bundle["imports_categorised"]   = cats
            bundle["imports_uncategorised"] = uncats

            # Original rules.json scoring (preserved)
            rules_result = score_imports_from_rules(raw_imports)
            sec_rules    = check_sections_from_rules(pe)
            rules_raw_score = (rules_result["total_score"]
                               + sec_rules["score"])
            rules_result["rules_verdict"] = get_verdict_from_rules(
                rules_raw_score)
            rules_result["sections"] = sec_rules
            bundle["rules_result"] = rules_result

            self._set_status("Classifying malware type...")
            bundle["classification"]    = classify_from_imports(raw_imports)
            bundle["behaviour_summary"] = get_behaviour_summary(cats)

            self._set_status("Extracting suspicious strings...")
            bundle["strings"] = extract_strings(path)

            self._set_status("Querying VirusTotal...")
            sha256 = bundle["hashes"].get("sha256", "")
            bundle["virustotal"] = (
                query_virustotal(sha256) if sha256 else {}
            )

            self._set_status("Generating verdict...")
            vt          = bundle["virustotal"]
            sec_summary = get_sections_risk_summary(bundle["sections"])
            str_score   = get_strings_risk_score(bundle["strings"])

            score = calculate_score(
                vt_detections=vt.get("positives", 0),
                vt_total=vt.get("total", 0),
                suspicious_imports_count=len(cats),
                packer_detected=len(bundle["packers"]) > 0,
                has_overlay=bundle["overlay"].get("has_overlay", False),
                blacklist_hits=len(
                    bundle["strings"].get("blacklist_hits", [])),
                suspicious_strings_score=min(str_score, 10),
                signature_risk=bundle["signature"].get("risk","UNKNOWN"),
                timestamp_flags=len(
                    bundle["file_info"].get("flags", [])),
                no_security_mitigations=not bool(
                    bundle["file_info"].get("security_features",[])),
                process_injection_apis=len(
                    cats.get("Process Injection",{}).get("apis",[])),
                anti_analysis_apis=len(
                    cats.get("Anti-Analysis / Evasion",{}).get("apis",[]))
            )

            bundle["verdict"] = generate_verdict(
                score=score,
                classification_results=bundle["classification"],
                packer_results=bundle["packers"],
                vt_detections=vt.get("positives", 0),
                vt_total=vt.get("total", 0),
                section_flags=sec_summary.get("all_flags", []),
                blacklist_hits=bundle["strings"].get("blacklist_hits",[]),
                metadata_flags=bundle["file_info"].get("flags", []),
                signature_info=bundle["signature"]
            )

            self.analysis_bundle = bundle
            self.root.after(0, self._display_results, bundle)

        except pefile.PEFormatError:
            self.root.after(0, self._analysis_error,
                "Not a valid PE file (PEFormatError).\n"
                "Only .exe, .dll, .sys, .drv files are supported.")
        except PermissionError:
            self.root.after(0, self._analysis_error,
                "Permission denied — cannot read this file.")
        except Exception as e:
            self.root.after(0, self._analysis_error, str(e))

    def _display_results(self, bundle):
        v      = bundle.get("verdict", {})
        vcolor = RISK_COLORS.get(v.get("risk_level","UNKNOWN"), "#888")

        self.lbl_verdict.config(
            text=f"{v.get('icon','')}  {v.get('verdict','')}",
            fg=vcolor)
        self.lbl_score.config(
            text=f"Score: {v.get('score',0)}/100", fg=vcolor)
        self.lbl_threat.config(
            text=f"Threat: {v.get('primary_threat','None identified')}",
            fg=TEXT_GREY)

        self._populate_overview(bundle)
        self._populate_imports(bundle)
        self._populate_sections(bundle)
        self._populate_strings(bundle)
        self._populate_virustotal(bundle)

        self._stop_progress()
        self.analyse_btn.config(state=tk.NORMAL)
        self._set_status(
            f"Complete — {bundle['file_info'].get('file_name','')} — "
            f"Score: {v.get('score',0)}/100 — "
            f"Verdict: {v.get('verdict','')}"
        )
        self.notebook.select(0)

    def _analysis_error(self, msg):
        self._stop_progress()
        self.analyse_btn.config(state=tk.NORMAL)
        messagebox.showerror("Analysis Error", msg)
        self._set_status(f"Error: {msg}")

    # ── Export ────────────────────────────────────────────────────────────

    def _export_report(self, fmt="both"):
        if not self.analysis_bundle:
            messagebox.showwarning("No Analysis",
                "Please analyse a file first.")
            return
        output_dir = filedialog.askdirectory(
            title="Select folder to save report")
        if not output_dir:
            return

        formats = ("json","txt") if fmt == "both" else (fmt,)
        results = export_report(
            self.analysis_bundle,
            output_dir=output_dir,
            formats=formats
        )

        parts = []
        for f, p in results.items():
            if str(p).startswith("ERROR"):
                parts.append(f"{f.upper()}: {p}")
            else:
                parts.append(f"{f.upper()} saved:\n{p}")

        self.lbl_export_status.config(
            text="Report exported successfully ✓")
        messagebox.showinfo("Export Complete", "\n\n".join(parts))

    # ── Utilities ─────────────────────────────────────────────────────────

    def _clear_all(self):
        self.file_path.set("")
        self.analysis_bundle = {}
        self.lbl_verdict.config(text="No file analysed yet", fg=TEXT_GREY)
        self.lbl_score.config(text="", fg=TEXT_GREY)
        self.lbl_threat.config(text="", fg=TEXT_GREY)
        for w in [self.txt_imports, self.txt_sections,
                  self.txt_strings, self.txt_vt]:
            write_to_text(w, [])
        for w in self.overview_inner.winfo_children():
            w.destroy()
        self._set_status("Cleared — ready for new analysis")

    def _set_status(self, msg):
        self.status_var.set(msg)
        self.root.update_idletasks()

    def _stop_progress(self):
        self.progress.stop()
        self.progress.pack_forget()
