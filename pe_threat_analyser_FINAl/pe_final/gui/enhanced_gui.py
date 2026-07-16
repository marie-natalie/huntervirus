"""
enhanced_gui.py  —  PE Threat Analyser v2.0
7-tab dark GUI: Overview, Imports, Sections, Strings,
VirusTotal, Quarantine, Report
"""
import tkinter as tk
from tkinter import ttk, filedialog, messagebox, scrolledtext
import threading, os, pefile

from analysis.analyser           import query_virustotal, score_imports_from_rules, check_sections_from_rules, get_verdict_from_rules
from analysis.malware_classifier import classify_from_imports, categorise_imports, get_behaviour_summary
from analysis.section_analyser   import analyse_sections, detect_packer, check_overlay, get_sections_risk_summary
from analysis.string_extractor   import extract_strings, get_strings_risk_score
from analysis.pe_metadata        import extract_metadata, compute_hashes, check_signature
from analysis.verdict_engine     import calculate_score, generate_verdict
from analysis.quarantine         import QuarantineEngine
from reports.report_exporter     import export_report

# ── Palette ───────────────────────────────────────────────────────────────────
BG       = "#1A1A2E"
PANEL    = "#16213E"
CARD     = "#0F3460"
INPUT    = "#1E2A4A"
BORDER   = "#1E3A5F"
ACCENT   = "#E94560"
BLUE     = "#4FC3F7"
GREEN    = "#00E676"
AMBER    = "#FFB300"
RED      = "#FF5252"
WHITE    = "#F5F5F5"
GREY     = "#9E9E9E"
DIM      = "#5C6BC0"

RISK_FG = {"CRITICAL":"#FF1744","HIGH":"#FF5252","MEDIUM":"#FFB300",
            "LOW":"#FFD740","CLEAN":"#00E676","NORMAL":"#00E676","UNKNOWN":"#9E9E9E"}
RISK_BG = {"CRITICAL":"#3D0000","HIGH":"#3D1000","MEDIUM":"#3D2800",
            "LOW":"#2D2800","CLEAN":"#003D1A","NORMAL":"#003D1A","UNKNOWN":PANEL}

# ── Helpers ───────────────────────────────────────────────────────────────────
def st(parent, h=40):
    w = scrolledtext.ScrolledText(parent, height=h, bg=PANEL, fg=WHITE,
        insertbackground=WHITE, font=("Consolas",10), wrap=tk.WORD,
        relief=tk.FLAT, borderwidth=0, padx=8, pady=6,
        selectbackground=CARD, selectforeground=WHITE)
    w.config(state=tk.DISABLED)
    return w

def wt(w, lines):
    w.config(state=tk.NORMAL); w.delete("1.0", tk.END)
    for item in lines:
        if isinstance(item, tuple): w.insert(tk.END, item[0], item[1])
        else: w.insert(tk.END, str(item)+"\n")
    w.config(state=tk.DISABLED)

def tags(w):
    w.tag_configure("h1",  foreground=BLUE,  font=("Segoe UI",11,"bold"))
    w.tag_configure("h2",  foreground=BLUE,  font=("Segoe UI", 9,"bold"))
    w.tag_configure("n",   foreground=WHITE, font=("Consolas",9))
    w.tag_configure("dim", foreground=GREY,  font=("Consolas",9))
    w.tag_configure("ok",  foreground=GREEN, font=("Consolas",9))
    w.tag_configure("wa",  foreground=AMBER, font=("Consolas",9))
    w.tag_configure("cr",  foreground=RED,   font=("Consolas",9,"bold"))
    w.tag_configure("hi",  foreground="#FF5252", font=("Consolas",9))
    w.tag_configure("me",  foreground=AMBER, font=("Consolas",9))
    w.tag_configure("lo",  foreground="#FFD740",font=("Consolas",9))

def rtag(r): return {"CRITICAL":"cr","HIGH":"hi","MEDIUM":"me","LOW":"lo",
                     "NORMAL":"ok","CLEAN":"ok"}.get(r,"n")

def sec_lbl(p, t, c=BLUE):
    tk.Label(p, text=t.upper(), bg=PANEL, fg=c,
             font=("Segoe UI",8,"bold"), anchor="w"
             ).pack(fill=tk.X, padx=14, pady=(10,3))

def card(p, pady=(4,4)):
    f = tk.Frame(p, bg=CARD, padx=12, pady=8)
    f.pack(fill=tk.X, padx=12, pady=pady)
    return f

def kv(p, label, value, vc=WHITE):
    f = tk.Frame(p, bg=CARD); f.pack(fill=tk.X, pady=1)
    tk.Label(f, text=f"{label}:", bg=CARD, fg=GREY,
             font=("Segoe UI",8), width=24, anchor="w").pack(side=tk.LEFT)
    tk.Label(f, text=str(value), bg=CARD, fg=vc,
             font=("Consolas",9), anchor="w",
             wraplength=500, justify=tk.LEFT).pack(side=tk.LEFT, fill=tk.X, expand=True)

def abtn(p, text, cmd, bg=BLUE, fg="#000"):
    return tk.Button(p, text=text, command=cmd, bg=bg, fg=fg,
                     font=("Segoe UI",9,"bold"), relief=tk.FLAT,
                     padx=12, pady=5, cursor="hand2")


# ── App ───────────────────────────────────────────────────────────────────────
class EnhancedPEAnalyserGUI:
    def __init__(self, root):
        self.root = root
        self.root.title("PE Threat Analyser  v2.0")
        self.root.geometry("1200x860")
        self.root.configure(bg=BG)
        self.root.resizable(True, True)
        self.file_path = tk.StringVar()
        self.bundle    = {}
        self.Q         = QuarantineEngine()
        self._build()

    # ── Build ─────────────────────────────────────────────────────────────
    def _build(self):
        self._titlebar()
        self._filebar()
        self._banner()
        self._tabs()
        self._statusbar()

    def _titlebar(self):
        b = tk.Frame(self.root, bg="#0D0D1A", height=52)
        b.pack(fill=tk.X); b.pack_propagate(False)
        tk.Label(b, text="🛡", bg="#0D0D1A", fg=ACCENT,
                 font=("Segoe UI",20)).pack(side=tk.LEFT, padx=(14,6))
        lf = tk.Frame(b, bg="#0D0D1A"); lf.pack(side=tk.LEFT)
        tk.Label(lf, text="PE Threat Analyser",
                 bg="#0D0D1A", fg=WHITE, font=("Segoe UI",13,"bold")).pack(anchor="w")
        tk.Label(lf, text="Static Malware Feature Extraction & Classification  —  v2.0",
                 bg="#0D0D1A", fg=DIM, font=("Segoe UI",8)).pack(anchor="w")

    def _filebar(self):
        b = tk.Frame(self.root, bg=BG, pady=10)
        b.pack(fill=tk.X, padx=14)
        tk.Label(b, text="File", bg=BG, fg=GREY,
                 font=("Segoe UI",8,"bold")).pack(side=tk.LEFT)
        self._entry = tk.Entry(b, textvariable=self.file_path,
            bg=INPUT, fg=WHITE, insertbackground=WHITE,
            font=("Consolas",9), relief=tk.FLAT, width=65,
            highlightthickness=1, highlightbackground=BORDER,
            highlightcolor=BLUE)
        self._entry.pack(side=tk.LEFT, padx=8, ipady=5)
        abtn(b, "Browse",     self._browse).pack(side=tk.LEFT, padx=3)
        self._abtn = abtn(b, "▶  Analyse", self._start, bg=GREEN)
        self._abtn.pack(side=tk.LEFT, padx=3)
        abtn(b, "Export Report", lambda: self._export("both"),
             bg="#2D3561", fg=WHITE).pack(side=tk.LEFT, padx=3)
        abtn(b, "Clear", self._clear, bg="#1A2040", fg=GREY).pack(side=tk.LEFT, padx=3)

    def _banner(self):
        self._bn = tk.Frame(self.root, bg="#0D0D1A", pady=10)
        self._bn.pack(fill=tk.X, padx=14)
        self._bicon   = tk.Label(self._bn, text="○", bg="#0D0D1A", fg=GREY,
                                 font=("Segoe UI",18))
        self._bicon.pack(side=tk.LEFT, padx=(0,10))
        inf = tk.Frame(self._bn, bg="#0D0D1A"); inf.pack(side=tk.LEFT)
        self._bverdict = tk.Label(inf, text="No file analysed",
                                  bg="#0D0D1A", fg=GREY, font=("Segoe UI",13,"bold"))
        self._bverdict.pack(anchor="w")
        self._bdetail  = tk.Label(inf, text="Browse for a PE file and click Analyse",
                                  bg="#0D0D1A", fg=DIM,  font=("Segoe UI",9))
        self._bdetail.pack(anchor="w")
        self._prog = ttk.Progressbar(self._bn, mode="indeterminate", length=200)
        self._qbtn = abtn(self._bn, "🔒  Quarantine This File",
                          self._quarantine_current, bg=RED, fg=WHITE)

    def _tabs(self):
        sty = ttk.Style(); sty.theme_use("clam")
        sty.configure("P.TNotebook", background=BG, borderwidth=0)
        sty.configure("P.TNotebook.Tab", background="#0D0D1A", foreground=GREY,
                       padding=[16,6], font=("Segoe UI",9,"bold"), borderwidth=0)
        sty.map("P.TNotebook.Tab",
                background=[("selected", PANEL)],
                foreground=[("selected", BLUE)])
        self._nb = ttk.Notebook(self.root, style="P.TNotebook")
        self._nb.pack(fill=tk.BOTH, expand=True, padx=14, pady=(0,6))
        for name, builder in [
            ("🔍  Overview",   self._build_overview),
            ("📦  Imports",    self._build_imports),
            ("📂  Sections",   self._build_sections),
            ("🔤  Strings",    self._build_strings),
            ("🌐  VirusTotal", self._build_vt),
            ("🔒  Quarantine", self._build_quarantine),
            ("📄  Report",     self._build_report),
        ]:
            f = tk.Frame(self._nb, bg=PANEL)
            self._nb.add(f, text=name)
            builder(f)

    def _statusbar(self):
        self._sv = tk.StringVar(value="Ready — browse for a PE file to begin")
        b = tk.Frame(self.root, bg="#0D0D1A", height=22)
        b.pack(fill=tk.X, side=tk.BOTTOM); b.pack_propagate(False)
        tk.Label(b, textvariable=self._sv, bg="#0D0D1A", fg=DIM,
                 font=("Segoe UI",8), anchor="w").pack(side=tk.LEFT, padx=10)

    # ── Tab builders ──────────────────────────────────────────────────────
    def _build_overview(self, f):
        c = tk.Canvas(f, bg=PANEL, highlightthickness=0)
        sb = ttk.Scrollbar(f, orient="vertical", command=c.yview)
        self._ov = tk.Frame(c, bg=PANEL)
        self._ov.bind("<Configure>",
                      lambda e: c.configure(scrollregion=c.bbox("all")))
        c.create_window((0,0), window=self._ov, anchor="nw")
        c.configure(yscrollcommand=sb.set)
        c.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        sb.pack(side=tk.RIGHT, fill=tk.Y)
        c.bind_all("<MouseWheel>",
                   lambda e: c.yview_scroll(int(-1*(e.delta/120)), "units"))

    def _build_imports(self, f):
        self._ti = st(f); self._ti.pack(fill=tk.BOTH, expand=True, padx=6, pady=6)
        tags(self._ti)

    def _build_sections(self, f):
        self._ts = st(f); self._ts.pack(fill=tk.BOTH, expand=True, padx=6, pady=6)
        tags(self._ts)

    def _build_strings(self, f):
        self._tstr = st(f); self._tstr.pack(fill=tk.BOTH, expand=True, padx=6, pady=6)
        tags(self._tstr)

    def _build_vt(self, f):
        self._tvt = st(f); self._tvt.pack(fill=tk.BOTH, expand=True, padx=6, pady=6)
        tags(self._tvt)

    def _build_quarantine(self, f):
        top = tk.Frame(f, bg=PANEL, pady=10); top.pack(fill=tk.X, padx=14)
        tk.Label(top, text="🔒  Quarantine Manager", bg=PANEL, fg=BLUE,
                 font=("Segoe UI",12,"bold")).pack(side=tk.LEFT)
        abtn(top, "↻  Refresh", self._refresh_q, bg=INPUT, fg=WHITE
             ).pack(side=tk.RIGHT)
        tk.Label(f,
            text=("Quarantined files are moved here, renamed with .quarantined extension, "
                  "and have their execute permissions stripped — they cannot be accidentally run."),
            bg=PANEL, fg=GREY, font=("Segoe UI",8),
            wraplength=950, justify=tk.LEFT, anchor="w"
        ).pack(fill=tk.X, padx=14, pady=(0,8))
        self._ql = tk.Frame(f, bg=PANEL)
        self._ql.pack(fill=tk.BOTH, expand=True, padx=14)
        self._qempty = tk.Label(self._ql, text="No files quarantined yet.",
                                bg=PANEL, fg=GREY, font=("Segoe UI",10))
        self._qempty.pack(pady=40)

    def _build_report(self, f):
        p = tk.Frame(f, bg=PANEL); p.pack(fill=tk.BOTH, expand=True, padx=24, pady=24)
        tk.Label(p, text="Export Analysis Report", bg=PANEL, fg=BLUE,
                 font=("Segoe UI",13,"bold")).pack(anchor="w", pady=(0,8))
        tk.Label(p,
            text=("Save the complete analysis to disk.\n"
                  "JSON — structured data, machine-readable.\n"
                  "TXT  — human-readable summary report."),
            bg=PANEL, fg=GREY, font=("Segoe UI",9), justify=tk.LEFT
        ).pack(anchor="w", pady=(0,20))
        bf = tk.Frame(p, bg=PANEL); bf.pack(anchor="w")
        for lbl, fmt, bg_, fg_ in [
            ("💾  Export JSON", "json", BLUE,     "#000"),
            ("📄  Export TXT",  "txt",  "#2D3561", WHITE),
            ("📦  Export Both", "both", "#2D3561", WHITE),
        ]:
            abtn(bf, lbl, lambda f2=fmt: self._export(f2), bg=bg_, fg=fg_
                 ).pack(side=tk.LEFT, padx=(0,10))
        self._elbl = tk.Label(p, text="", bg=PANEL, fg=GREEN, font=("Segoe UI",9))
        self._elbl.pack(anchor="w", pady=(20,0))

    # ── Populators ────────────────────────────────────────────────────────
    def _pop_overview(self, b):
        for w in self._ov.winfo_children(): w.destroy()
        v   = b.get("verdict",    {})
        fi  = b.get("file_info",  {})
        h   = b.get("hashes",     {})
        sig = b.get("signature",  {})
        cls = b.get("classification", [])
        pac = b.get("packers",    [])
        ov2 = b.get("overlay",    {})
        beh = b.get("behaviour_summary", [])
        rr  = b.get("rules_result",{})
        risk  = v.get("risk_level","UNKNOWN")
        rfg   = RISK_FG.get(risk,"#888")
        rbg   = RISK_BG.get(risk, PANEL)

        # Verdict card
        vc = tk.Frame(self._ov, bg=rbg, padx=16, pady=14)
        vc.pack(fill=tk.X, padx=12, pady=(12,6))
        tr = tk.Frame(vc, bg=rbg); tr.pack(fill=tk.X)
        tk.Label(tr, text=f"{v.get('icon','○')}  {v.get('verdict','')}",
                 bg=rbg, fg=rfg, font=("Segoe UI",16,"bold")).pack(side=tk.LEFT)
        tk.Label(tr, text=f"Score: {v.get('score',0)} / 100    Risk: {risk}",
                 bg=rbg, fg=rfg, font=("Segoe UI",10,"bold")).pack(side=tk.RIGHT)
        tk.Label(vc, text=v.get("action",""), bg=rbg, fg=WHITE,
                 font=("Segoe UI",9), wraplength=940,
                 justify=tk.LEFT).pack(anchor="w", pady=(8,0))
        if rr:
            tk.Label(vc,
                     text=f"  Rules.json score: {rr.get('total_score',0)}  →  {rr.get('rules_verdict','')}",
                     bg=rbg, fg=GREY, font=("Segoe UI",8)).pack(anchor="w", pady=(4,0))

        # File info
        sec_lbl(self._ov, "File Information")
        fc = card(self._ov)
        kv(fc, "File Name",     fi.get("file_name",""))
        kv(fc, "Size",          f"{fi.get('file_size_kb','')} KB  ({fi.get('file_size_b','')} bytes)")
        kv(fc, "Architecture",  fi.get("machine_type",""))
        kv(fc, "Subsystem",     fi.get("subsystem",""))
        kv(fc, "Compile Time",  fi.get("compile_time",""),
           vc=AMBER if fi.get("flags") else WHITE)
        kv(fc, "Entry Point",   fi.get("entry_point",""))
        kv(fc, "Entry Section", fi.get("entry_point_section",""))
        kv(fc, "Is DLL",        "Yes" if fi.get("is_dll") else "No")
        kv(fc, "Sections",      str(fi.get("number_of_sections","")))
        sf = fi.get("security_features",[])
        kv(fc, "Mitigations",
           ", ".join(sf) if sf else "NONE — no ASLR / DEP / CFG",
           vc=RED if not sf else GREEN)

        # Hashes
        sec_lbl(self._ov, "File Hashes")
        hc = card(self._ov)
        kv(hc, "MD5",    h.get("md5",""))
        kv(hc, "SHA1",   h.get("sha1",""))
        kv(hc, "SHA256", h.get("sha256",""))

        # Signature
        sec_lbl(self._ov, "Digital Signature")
        sc = card(self._ov)
        sfg = RISK_FG.get(sig.get("risk","UNKNOWN"),"#888")
        kv(sc, "Status", f"{sig.get('icon','')}  {sig.get('label','')}", vc=sfg)
        if sig.get("signer") and sig.get("signer") not in ("N/A",""):
            kv(sc, "Signer", sig.get("signer",""))

        # Packer
        sec_lbl(self._ov, "Packer / Protector Detection")
        pc = card(self._ov)
        if pac:
            for p in pac:
                kv(pc, p.get("name",""), p.get("evidence",""), vc=RED)
        else:
            kv(pc, "Result", "No known packers detected", vc=GREEN)

        if ov2.get("has_overlay"):
            sec_lbl(self._ov, "⚠  Overlay Detected", AMBER)
            oc = card(self._ov)
            tk.Label(oc, text=ov2.get("flag",""), bg=CARD, fg=AMBER,
                     font=("Segoe UI",8), wraplength=900,
                     justify=tk.LEFT).pack(anchor="w")

        # Classification
        sec_lbl(self._ov, "Malware Classification")
        if cls:
            for item in cls[:7]:
                mt   = item[0] if isinstance(item,tuple) else item.get("type","")
                d    = item[1] if isinstance(item,tuple) else item
                conf = d.get("confidence",0) if isinstance(d,dict) else 0
                sev  = d.get("severity","")  if isinstance(d,dict) else ""
                desc = d.get("description","") if isinstance(d,dict) else ""
                fg2  = RISK_FG.get(sev,"#888")
                bg2  = RISK_BG.get(sev, CARD)
                row  = tk.Frame(self._ov, bg=bg2, padx=12, pady=7)
                row.pack(fill=tk.X, padx=12, pady=2)
                lf2 = tk.Frame(row, bg=bg2); lf2.pack(side=tk.LEFT)
                tk.Label(lf2, text=mt, bg=bg2, fg=fg2,
                         font=("Segoe UI",10,"bold"),
                         width=22, anchor="w").pack(anchor="w")
                tk.Label(lf2, text=desc, bg=bg2, fg=GREY,
                         font=("Segoe UI",8), wraplength=310,
                         anchor="w").pack(anchor="w")
                rf2 = tk.Frame(row, bg=bg2); rf2.pack(side=tk.RIGHT, anchor="n")
                bw  = 180; filled = int((conf/100)*bw)
                bc  = tk.Canvas(rf2, width=bw, height=16,
                                bg="#0D0D1A", highlightthickness=0)
                bc.pack()
                bc.create_rectangle(0,0,filled,16, fill=fg2, outline="")
                bc.create_text(bw//2, 8, text=f"{conf}%  [{sev}]",
                               fill="white", font=("Segoe UI",8,"bold"))
        else:
            c2 = card(self._ov)
            kv(c2, "Result",
               "No specific malware type matched from import signatures", vc=GREY)

        # Behaviour
        if beh:
            sec_lbl(self._ov, "Behaviour Summary")
            bc2 = card(self._ov)
            for line in beh:
                tk.Label(bc2, text=line, bg=CARD, fg=WHITE,
                         font=("Segoe UI",9), anchor="w").pack(anchor="w", pady=1)

        # Flags
        flags = fi.get("flags",[])
        if flags:
            sec_lbl(self._ov, "⚠  Header Anomaly Flags", RED)
            fc2 = card(self._ov)
            for flag in flags:
                tk.Label(fc2, text=f"  ⚠  {flag}", bg=CARD, fg=AMBER,
                         font=("Segoe UI",8), wraplength=900,
                         anchor="w").pack(anchor="w", pady=2)

        # Key indicators
        ki = v.get("key_indicators",[])
        if ki:
            sec_lbl(self._ov, "Key Indicators")
            kic = card(self._ov)
            for ind in ki:
                tk.Label(kic, text=f"  •  {ind}", bg=CARD, fg=AMBER,
                         font=("Segoe UI",8), wraplength=900,
                         anchor="w").pack(anchor="w", pady=1)

    def _pop_imports(self, b):
        cats  = b.get("imports_categorised",{})
        uncats= b.get("imports_uncategorised",[])
        rr    = b.get("rules_result",{})
        lines = [("IMPORT API ANALYSIS\n\n","h1")]
        rc = rr.get("categories",{})
        if rc:
            lines.append(("Rules.json Suspicious Matches\n","h2"))
            for cat, data in rc.items():
                lines.append((f"  [{data['severity'].upper()}]  {cat}  (+{data['points']} pts)\n","wa"))
                for api in data["matched"]:
                    lines.append((f"    • {api}\n","n"))
            lines.append(("\n","n"))
        if cats:
            lines.append(("Behaviour Category Breakdown\n\n","h2"))
            for category, data in cats.items():
                rt = rtag(data.get("risk","NORMAL"))
                lines.append((f"  [{data.get('risk','')}]  {category}  ({data.get('count',0)} APIs)\n",rt))
                lines.append((f"  {data.get('description','')}\n","dim"))
                for api in data.get("apis",[]):
                    lines.append((f"    • {api}\n","n"))
                lines.append(("\n","n"))
        if uncats:
            lines.append(("Uncategorised Imports\n","h2"))
            for api in uncats[:60]:
                lines.append((f"  • {api}\n","dim"))
            if len(uncats)>60:
                lines.append((f"  ... and {len(uncats)-60} more\n","dim"))
        if not cats and not uncats:
            lines.append(("No imports found — file may be packed.\n","wa"))
        wt(self._ti, lines)

    def _pop_sections(self, b):
        secs = b.get("sections",[])
        pac  = b.get("packers",[])
        ov2  = b.get("overlay",{})
        lines= [("PE SECTIONS ANALYSIS\n\n","h1")]
        lines.append((f"  {'Name':<14} {'Raw KB':>8} {'Virt KB':>8} {'Entropy':>9}  {'RWX':<5}  {'Risk':<10}  Description\n","dim"))
        lines.append(("  "+"─"*76+"\n","dim"))
        for s in secs:
            rt  = rtag(s.get("risk","NORMAL"))
            rwx = (("R" if s.get("readable") else "-")+
                   ("W" if s.get("writable")  else "-")+
                   ("X" if s.get("executable") else "-"))
            lines.append((f"  {s['name']:<14} {s.get('raw_size_kb',0):>8.1f} "
                          f"{s.get('virtual_size_kb',0):>8.1f} {s.get('entropy',0):>9.4f}  "
                          f"{rwx:<5}  {s.get('risk',''):<10}  {s.get('standard_desc','')}\n",rt))
            for flag in s.get("flags",[]):
                lines.append((f"    ⚠  {flag}\n","wa"))
        lines.append(("\n\nPACKER DETECTION\n","h2"))
        if pac:
            for p in pac:
                lines.append((f"  ⚠  {p['name']}\n","wa"))
                lines.append((f"     {p['description']}\n","dim"))
                lines.append((f"     Evidence: {p['evidence']}\n\n","dim"))
        else:
            lines.append(("  ✓ No known packers detected\n","ok"))
        lines.append(("\nOVERLAY DETECTION\n","h2"))
        if ov2.get("has_overlay"):
            lines.append((f"  ⚠  {ov2.get('flag','')}\n","wa"))
        else:
            lines.append(("  ✓ No overlay detected\n","ok"))
        wt(self._ts, lines)

    def _pop_strings(self, b):
        sr   = b.get("strings",{})
        pm   = sr.get("pattern_matches",{})
        bh   = sr.get("blacklist_hits",[])
        lines= [("SUSPICIOUS STRING EXTRACTION\n\n","h1")]
        lines.append((f"  Total strings   : {sr.get('total_strings',0)}\n","n"))
        lines.append((f"  Unique strings  : {sr.get('unique_strings',0)}\n","n"))
        lines.append((f"  Blacklist hits  : {len(bh)}\n\n","wa" if bh else "n"))
        for cat, found in pm.items():
            if found:
                lines.append((f"{cat}  ({len(found)} found)\n","h2"))
                for s in found[:10]:
                    lines.append((f"  → {s[:120]}\n","wa"))
                if len(found)>10:
                    lines.append((f"  ... and {len(found)-10} more\n\n","dim"))
                else:
                    lines.append(("\n","n"))
        if bh:
            lines.append(("BLACKLISTED KEYWORD MATCHES\n","h2"))
            for hit in bh:
                lines.append((f"  ⚠  Keyword: '{hit['matched_keyword']}'\n","wa"))
                lines.append((f"     Found in: \"{hit['string'][:100]}\"\n\n","n"))
        if not any(pm.values()) and not bh:
            lines.append(("  No suspicious strings detected.\n","ok"))
        wt(self._tstr, lines)

    def _pop_vt(self, b):
        vt   = b.get("virustotal", {})
        lines = [("VIRUSTOTAL ANALYSIS\n\n", "h1")]

        if vt.get("error"):
            lines.append((f"  ✗  {vt['error']}\n\n", "wa"))
            lines.append((
                "  How to fix:\n"
                "  1. Open rules.json in your project folder\n"
                "  2. Add this line right after the opening {:\n"
                "       \"virustotal_api_key\": \"your_key_here\",\n"
                "  3. Restart the tool (key is read on startup)\n\n"
                "  Get a free key at: https://www.virustotal.com\n"
                "  (Sign up → Profile icon → API Key)\n", "dim"))

        elif vt.get("not_in_database"):
            lines.append(("  ℹ  File not found in VirusTotal database\n\n", "n"))
            lines.append((f"  {vt.get('verbose_msg', '')}\n", "dim"))
            lines.append(("\n  This is expected for locally-generated test samples.\n"
                          "  The score shown is based on static analysis only.\n", "dim"))

        elif not vt:
            lines.append(("  Not checked.\n", "dim"))

        else:
            pos   = vt.get("positives", 0)
            total = vt.get("total",     0)
            ratio = (pos / total * 100) if total > 0 else 0
            tag   = "cr" if pos >= 5 else ("wa" if pos > 0 else "ok")

            lines.append((f"  Detections : {pos} / {total}  ({ratio:.1f}%)\n", tag))
            lines.append((f"  Scan Date  : {vt.get('scan_date', 'N/A')}\n", "n"))
            lines.append((f"  Report     : {vt.get('permalink', 'N/A')}\n\n", "dim"))

            scans   = vt.get("scans", {})
            flagged = {e: r for e, r in scans.items() if r.get("detected")}
            clean_e = {e: r for e, r in scans.items() if not r.get("detected")}

            if flagged:
                lines.append(("FLAGGING ENGINES\n", "h2"))
                for eng, res in sorted(flagged.items()):
                    lines.append((f"  ⚠  {eng:<32} {res.get('result', '')}\n", "wa"))
                lines.append(("\n", "n"))
            if clean_e:
                lines.append(("CLEAN ENGINES\n", "h2"))
                for eng in sorted(clean_e.keys())[:20]:
                    lines.append((f"  ✓  {eng}\n", "ok"))
                if len(clean_e) > 20:
                    lines.append((f"  ... and {len(clean_e)-20} more clean\n", "dim"))

        wt(self._tvt, lines)

    def _refresh_q(self):
        for w in self._ql.winfo_children(): w.destroy()
        entries = [e for e in self.Q.get_quarantine_list() if not e.get("restored")]
        if not entries:
            tk.Label(self._ql, text="No files currently quarantined.",
                     bg=PANEL, fg=GREY, font=("Segoe UI",10)).pack(pady=40)
            return
        for entry in entries:
            self._q_entry(entry)

    def _q_entry(self, entry):
        sha   = entry.get("sha256","")
        name  = entry.get("original_name","Unknown")
        score = entry.get("score",0)
        verd  = entry.get("verdict","")
        qtime = entry.get("quarantined_at","")[:16].replace("T"," ")
        orig  = entry.get("original_path","")
        risk  = "CRITICAL" if score>=80 else "HIGH" if score>=60 else "MEDIUM"
        rfg   = RISK_FG.get(risk,"#888")
        rbg   = RISK_BG.get(risk, CARD)
        row   = tk.Frame(self._ql, bg=rbg, padx=12, pady=10)
        row.pack(fill=tk.X, pady=4)
        lf = tk.Frame(row, bg=rbg); lf.pack(side=tk.LEFT, fill=tk.X, expand=True)
        tk.Label(lf, text=f"🔒  {name}", bg=rbg, fg=rfg,
                 font=("Segoe UI",10,"bold")).pack(anchor="w")
        tk.Label(lf, text=f"Verdict: {verd}   Score: {score}/100   Quarantined: {qtime}",
                 bg=rbg, fg=GREY, font=("Segoe UI",8)).pack(anchor="w")
        tk.Label(lf, text=f"Original: {orig}",
                 bg=rbg, fg=DIM, font=("Consolas",8)).pack(anchor="w")
        tk.Label(lf, text=f"SHA256: {sha[:48]}...",
                 bg=rbg, fg=DIM, font=("Consolas",8)).pack(anchor="w")
        rf = tk.Frame(row, bg=rbg); rf.pack(side=tk.RIGHT, anchor="n")
        abtn(rf, "↩  Restore",       lambda s=sha: self._restore(s),
             bg="#2D3561", fg=WHITE).pack(pady=2, fill=tk.X)
        abtn(rf, "🗑  Delete Forever", lambda s=sha: self._delete(s),
             bg=RED, fg=WHITE).pack(pady=2, fill=tk.X)

    # ── Pipeline ──────────────────────────────────────────────────────────
    def _browse(self):
        p = filedialog.askopenfilename(
            title="Select PE File",
            filetypes=[("PE Files","*.exe *.dll *.sys *.drv *.scr"),
                       ("All Files","*.*")])
        if p: self.file_path.set(p)

    def _start(self):
        path = self.file_path.get().strip()
        if not path or not os.path.isfile(path):
            messagebox.showerror("Error","Please select a valid file first."); return
        self._abtn.config(state=tk.DISABLED)
        self._prog.pack(side=tk.RIGHT, padx=15); self._prog.start(10)
        self._qbtn.pack_forget()
        self._set_status("Analysing…")
        threading.Thread(target=self._run, args=(path,), daemon=True).start()

    def _run(self, path):
        try:
            b = {}
            self._set_status("Loading PE file…")
            pe = pefile.PE(path)
            self._set_status("Computing hashes…")
            b["hashes"]    = compute_hashes(path)
            self._set_status("Extracting PE metadata…")
            b["file_info"] = extract_metadata(pe, path)
            self._set_status("Checking digital signature…")
            b["signature"] = check_signature(path)
            self._set_status("Analysing sections…")
            b["sections"]  = analyse_sections(pe)
            b["packers"]   = detect_packer(pe)
            b["overlay"]   = check_overlay(pe, path)
            self._set_status("Categorising imports…")
            raw = []
            if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
                for entry in pe.DIRECTORY_ENTRY_IMPORT:
                    for imp in entry.imports:
                        if imp.name:
                            raw.append(imp.name.decode(errors="ignore"))
            b["raw_imports"] = raw
            cats, uncats = categorise_imports(raw)
            b["imports_categorised"]   = cats
            b["imports_uncategorised"] = uncats
            rr = score_imports_from_rules(raw)
            sr = check_sections_from_rules(pe)
            rr["rules_verdict"] = get_verdict_from_rules(rr["total_score"]+sr["score"])
            rr["sections"] = sr
            b["rules_result"] = rr
            self._set_status("Classifying malware type…")
            b["classification"]    = classify_from_imports(raw)
            b["behaviour_summary"] = get_behaviour_summary(cats)
            self._set_status("Extracting suspicious strings…")
            b["strings"] = extract_strings(path)
            self._set_status("Querying VirusTotal…")
            sha256 = b["hashes"].get("sha256","")
            b["virustotal"] = query_virustotal(sha256) if sha256 else {}
            self._set_status("Generating verdict…")
            vt   = b["virustotal"]
            ss   = get_sections_risk_summary(b["sections"])
            strs = get_strings_risk_score(b["strings"])
            score = calculate_score(
                vt_detections=vt.get("positives",0),
                vt_total=vt.get("total",0),
                suspicious_imports_count=len(cats),
                import_categories=cats,
                packer_detected=len(b["packers"])>0,
                has_overlay=b["overlay"].get("has_overlay",False),
                blacklist_hits=len(b["strings"].get("blacklist_hits",[])),
                suspicious_strings_score=min(strs,10),
                signature_risk=b["signature"].get("risk","UNKNOWN"),
                timestamp_flags=len(b["file_info"].get("flags",[])),
                no_security_mitigations=not bool(b["file_info"].get("security_features",[])),
                process_injection_apis=len(cats.get("Process Injection",{}).get("apis",[])),
                anti_analysis_apis=len(cats.get("Anti-Analysis / Evasion",{}).get("apis",[]))
            )
            b["verdict"] = generate_verdict(
                score=score,
                classification_results=b["classification"],
                packer_results=b["packers"],
                vt_detections=vt.get("positives",0),
                vt_total=vt.get("total",0),
                section_flags=ss.get("all_flags",[]),
                blacklist_hits=b["strings"].get("blacklist_hits",[]),
                metadata_flags=b["file_info"].get("flags",[]),
                signature_info=b["signature"]
            )
            self.bundle = b
            self.root.after(0, self._display, b)
        except pefile.PEFormatError:
            self.root.after(0, self._err,
                "Not a valid PE file.\nSupported: .exe .dll .sys .drv .scr")
        except PermissionError:
            self.root.after(0, self._err, "Permission denied reading this file.")
        except Exception as e:
            self.root.after(0, self._err, str(e))

    def _display(self, b):
        v    = b.get("verdict",{})
        risk = v.get("risk_level","UNKNOWN")
        rfg  = RISK_FG.get(risk,"#888")
        self._bicon.config(text=v.get("icon","○"), fg=rfg)
        self._bverdict.config(
            text=f"{v.get('verdict','')}  —  Risk: {risk}  —  Score: {v.get('score',0)}/100",
            fg=rfg)
        self._bdetail.config(
            text=f"Primary Threat: {v.get('primary_threat','None identified')}",
            fg=GREY)
        if v.get("score",0) >= 40:
            self._qbtn.pack(side=tk.RIGHT, padx=12)
        self._pop_overview(b)
        self._pop_imports(b)
        self._pop_sections(b)
        self._pop_strings(b)
        self._pop_vt(b)
        self._refresh_q()
        self._stop_prog()
        self._abtn.config(state=tk.NORMAL)
        self._set_status(
            f"Complete — {b['file_info'].get('file_name','')} — "
            f"Score: {v.get('score',0)}/100 — {v.get('verdict','')}")
        self._nb.select(0)

    def _err(self, msg):
        self._stop_prog(); self._abtn.config(state=tk.NORMAL)
        messagebox.showerror("Analysis Error", msg)
        self._set_status(f"Error: {msg}")

    # ── Quarantine actions ────────────────────────────────────────────────
    def _quarantine_current(self):
        if not self.bundle: return
        path  = self.file_path.get().strip()
        sha   = self.bundle.get("hashes",{}).get("sha256","")
        v     = self.bundle.get("verdict",{})
        score = v.get("score",0); verd = v.get("verdict","SUSPICIOUS")
        if not path or not os.path.isfile(path):
            messagebox.showerror("Error","Original file not found."); return
        if not messagebox.askyesno("Confirm Quarantine",
            f"Quarantine this file?\n\n"
            f"File:    {os.path.basename(path)}\n"
            f"Verdict: {verd}\nScore:   {score}/100\n\n"
            f"The file will be moved, renamed, and its execute permissions removed.\n"
            f"You can restore it later from the Quarantine tab."): return
        result = self.Q.quarantine_file(path, sha, verd, score)
        if result["success"]:
            messagebox.showinfo("Quarantined", result["message"])
            self._qbtn.pack_forget()
            self._refresh_q(); self._nb.select(5)
            self._set_status(f"Quarantined — {os.path.basename(path)}")
        else:
            messagebox.showerror("Quarantine Failed", result["message"])

    def _restore(self, sha):
        if not messagebox.askyesno("Restore File",
            "Restore to original location?\n\n"
            "⚠  This file was flagged as malicious.\n"
            "Only restore if you are certain it is safe."): return
        r = self.Q.restore_file(sha)
        messagebox.showinfo("Restored", r["message"]) if r["success"] else \
            messagebox.showerror("Restore Failed", r["message"])
        self._refresh_q()

    def _delete(self, sha):
        if not messagebox.askyesno("Permanent Delete",
            "Permanently delete this file?\n\nThis cannot be undone."): return
        r = self.Q.delete_permanently(sha)
        messagebox.showinfo("Deleted", r["message"]) if r["success"] else \
            messagebox.showerror("Delete Failed", r["message"])
        self._refresh_q()

    # ── Export ────────────────────────────────────────────────────────────
    def _export(self, fmt="both"):
        if not self.bundle:
            messagebox.showwarning("No Analysis","Analyse a file first."); return
        d = filedialog.askdirectory(title="Select output folder")
        if not d: return
        fmts = ("json","txt") if fmt=="both" else (fmt,)
        res  = export_report(self.bundle, output_dir=d, formats=fmts)
        parts= [f"{f.upper()} saved:\n{p}" if not str(p).startswith("ERROR")
                else f"{f.upper()} ERROR: {p}" for f,p in res.items()]
        self._elbl.config(text="Exported successfully ✓")
        messagebox.showinfo("Export Complete", "\n\n".join(parts))

    # ── Utilities ─────────────────────────────────────────────────────────
    def _clear(self):
        self.file_path.set(""); self.bundle = {}
        self._bicon.config(text="○", fg=GREY)
        self._bverdict.config(text="No file analysed", fg=GREY)
        self._bdetail.config(text="Browse for a PE file and click Analyse", fg=DIM)
        self._qbtn.pack_forget()
        for w in [self._ti, self._ts, self._tstr, self._tvt]: wt(w, [])
        for w in self._ov.winfo_children(): w.destroy()
        self._set_status("Cleared — ready")

    def _set_status(self, msg):
        self._sv.set(msg); self.root.update_idletasks()

    def _stop_prog(self):
        self._prog.stop(); self._prog.pack_forget()
