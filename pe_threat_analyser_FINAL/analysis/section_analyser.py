"""
section_analyser.py
-------------------
Analyses PE file sections for entropy, packer detection,
suspicious characteristics, and overlay detection.

Usage:
    from analysis.section_analyser import analyse_sections, detect_packer, check_overlay
"""

import os

# ─────────────────────────────────────────────────────────────────────────────
# KNOWN PACKER SIGNATURES
# ─────────────────────────────────────────────────────────────────────────────

KNOWN_PACKERS = {
    "UPX": {
        "sections": ["upx0", "upx1", "upx2"],
        "description": "Ultimate Packer for eXecutables - most common packer"
    },
    "ASPack": {
        "sections": ["aspack", "adata", ".aspack"],
        "description": "ASPack commercial packer"
    },
    "Themida / WinLicense": {
        "sections": ["themida", ".themida", "winlicense"],
        "description": "Strong commercial protector - often used to hide malware"
    },
    "VMProtect": {
        "sections": ["vmp0", "vmp1", ".vmp0", ".vmp1", ".vmprotect"],
        "description": "VMProtect - virtualises code to obstruct analysis"
    },
    "PECompact": {
        "sections": ["pec1", "pec2", ".pec1", ".pec2"],
        "description": "PECompact executable packer"
    },
    "NsPack": {
        "sections": ["nsp0", "nsp1", ".nsp0", ".nsp1"],
        "description": "NsPack packer"
    },
    "FSG": {
        "sections": [".fsg", "fsg"],
        "description": "Fast Small Good packer"
    },
    "PESpin": {
        "sections": [".spin"],
        "description": "PESpin protector"
    },
    "MPRESS": {
        "sections": [".mpress1", ".mpress2"],
        "description": "MPRESS packer"
    },
    "Enigma Protector": {
        "sections": [".enigma1", ".enigma2"],
        "description": "Enigma Protector - commercial software protector"
    },
    "Armadillo": {
        "sections": ["armadillo"],
        "description": "Armadillo software protection system"
    }
}

# Section names that are legitimate in standard PE files
STANDARD_SECTIONS = {
    ".text":   "Executable code",
    ".data":   "Initialised data",
    ".rdata":  "Read-only data / imports",
    ".bss":    "Uninitialised data",
    ".rsrc":   "Resources (icons, strings, dialogs)",
    ".reloc":  "Relocation table",
    ".edata":  "Export directory",
    ".idata":  "Import directory",
    ".pdata":  "Exception information",
    ".tls":    "Thread local storage",
    ".debug":  "Debug information",
    ".xdata":  "Exception handler data"
}


# ─────────────────────────────────────────────────────────────────────────────
# ENTROPY THRESHOLDS
# ─────────────────────────────────────────────────────────────────────────────
#   0.0 – 1.0  : Almost all zeros (padding or null data)
#   1.0 – 5.0  : Normal data / uncompressed code
#   5.0 – 6.5  : Normal executable code (.text section typical range)
#   6.5 – 7.0  : Elevated - possibly compressed resources
#   7.0 – 8.0  : High - likely encrypted or packed content


def get_entropy_label(entropy):
    """Return a human readable label and risk colour for a given entropy value."""
    if entropy < 1.0:
        return "VERY LOW (zero-padded or sparse data)", "#888888"
    elif entropy < 5.0:
        return "NORMAL", "#00AA00"
    elif entropy < 6.5:
        return "NORMAL (typical executable)", "#00AA00"
    elif entropy < 7.0:
        return "ELEVATED - possible compression", "#FFA500"
    else:
        return "HIGH - likely packed or encrypted", "#FF0000"


def analyse_sections(pe):
    """
    Analyse each PE section for entropy and suspicious characteristics.

    Parameters:
        pe: pefile.PE object

    Returns:
        list of dicts, one per section, with keys:
            name, raw_size, virtual_size, entropy, entropy_label,
            executable, writable, readable, flags, risk
    """
    sections_data = []

    for section in pe.sections:
        name = section.Name.decode(errors="replace").rstrip("\x00").strip()
        raw_size = section.SizeOfRawData
        virtual_size = section.Misc_VirtualSize
        entropy = round(section.get_entropy(), 4)
        characteristics = section.Characteristics

        # Permission flags
        is_executable = bool(characteristics & 0x20000000)
        is_writable   = bool(characteristics & 0x80000000)
        is_readable    = bool(characteristics & 0x40000000)

        entropy_label, entropy_color = get_entropy_label(entropy)
        flags = []
        risk = "NORMAL"

        # ── Entropy flags ──────────────────────────────────────────────────
        if entropy > 7.0:
            flags.append("HIGH ENTROPY (>7.0) - section is likely packed or encrypted")
            risk = "HIGH"
        elif entropy > 6.5:
            flags.append("ELEVATED ENTROPY (>6.5) - possible compression")
            if risk == "NORMAL":
                risk = "MEDIUM"

        # ── VirtualSize vs RawSize ratio ───────────────────────────────────
        if virtual_size > 0 and raw_size > 0:
            ratio = virtual_size / raw_size
            if ratio > 10:
                flags.append(
                    f"VirtualSize is {ratio:.0f}x larger than RawSize - "
                    f"file likely unpacks itself in memory"
                )
                risk = "HIGH"
            elif ratio > 5:
                flags.append(
                    f"VirtualSize is {ratio:.1f}x larger than RawSize - suspicious"
                )
                if risk == "NORMAL":
                    risk = "MEDIUM"
        elif raw_size == 0 and virtual_size > 0:
            flags.append(
                "Zero raw size with non-zero virtual size - "
                "section only exists in memory (possible injection target)"
            )
            risk = "HIGH"

        # ── Executable + Writable ──────────────────────────────────────────
        if is_executable and is_writable:
            flags.append(
                "EXECUTABLE + WRITABLE - unusual combination, "
                "common in self-modifying or injected code"
            )
            risk = "HIGH"

        # ── Unknown / suspicious section names ────────────────────────────
        name_lower = name.lower()
        packer_hit = None
        for packer_name, pdata in KNOWN_PACKERS.items():
            if any(s in name_lower for s in pdata["sections"]):
                packer_hit = packer_name
                flags.append(f"KNOWN PACKER SECTION: '{name}' matches {packer_name}")
                risk = "HIGH"
                break

        if not packer_hit and name not in STANDARD_SECTIONS and name != "":
            flags.append(f"NON-STANDARD section name: '{name}'")
            if risk == "NORMAL":
                risk = "LOW"

        sections_data.append({
            "name":          name if name else "(empty name)",
            "raw_size":      raw_size,
            "raw_size_kb":   round(raw_size / 1024, 2),
            "virtual_size":  virtual_size,
            "virtual_size_kb": round(virtual_size / 1024, 2),
            "entropy":       entropy,
            "entropy_label": entropy_label,
            "entropy_color": entropy_color,
            "executable":    is_executable,
            "writable":      is_writable,
            "readable":      is_readable,
            "flags":         flags,
            "risk":          risk,
            "standard_desc": STANDARD_SECTIONS.get(name, "Non-standard section")
        })

    return sections_data


def detect_packer(pe):
    """
    Detect known packers from section names and import table size.

    Parameters:
        pe: pefile.PE object

    Returns:
        list of dicts: [{name, description, evidence}]
    """
    found = []
    seen = set()

    # ── Check section names against packer signatures ──────────────────────
    for section in pe.sections:
        name = section.Name.decode(errors="replace").rstrip("\x00").lower()
        for packer_name, pdata in KNOWN_PACKERS.items():
            if packer_name not in seen:
                if any(s in name for s in pdata["sections"]):
                    found.append({
                        "name": packer_name,
                        "description": pdata["description"],
                        "evidence": f"Section name '{name}' matches {packer_name} signature"
                    })
                    seen.add(packer_name)

    # ── Check import table ─────────────────────────────────────────────────
    try:
        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            import_count = sum(
                len(entry.imports)
                for entry in pe.DIRECTORY_ENTRY_IMPORT
            )
            if import_count == 0:
                found.append({
                    "name": "Unknown Packer",
                    "description": "Import table is empty - file almost certainly packed",
                    "evidence": "No imports found in DIRECTORY_ENTRY_IMPORT"
                })
            elif import_count < 5:
                found.append({
                    "name": "Possibly Packed",
                    "description": "Very few imports visible - real imports may be hidden by packer",
                    "evidence": f"Only {import_count} import(s) found (normal files have 20+)"
                })
        else:
            found.append({
                "name": "No Import Table",
                "description": "Import directory is missing entirely - strong packing indicator",
                "evidence": "DIRECTORY_ENTRY_IMPORT not present in PE"
            })
    except Exception:
        pass

    return found


def check_overlay(pe, file_path):
    """
    Check if the PE file has data appended after the last section (overlay).
    Overlays are sometimes used to bundle additional payloads.

    Parameters:
        pe:        pefile.PE object
        file_path: path to the file on disk

    Returns:
        dict with keys: has_overlay, overlay_offset, overlay_size, flag
    """
    try:
        file_size = os.path.getsize(file_path)

        if not pe.sections:
            return {"has_overlay": False, "overlay_offset": 0,
                    "overlay_size": 0, "flag": ""}

        last_section = pe.sections[-1]
        overlay_offset = (
            last_section.PointerToRawData + last_section.SizeOfRawData
        )
        overlay_size = file_size - overlay_offset

        if overlay_size > 0:
            flag = (
                f"OVERLAY DETECTED: {overlay_size} bytes ({round(overlay_size/1024,1)} KB) "
                f"of data exists after the last PE section. "
                f"May contain embedded payloads, scripts, or additional malware."
            )
            return {
                "has_overlay": True,
                "overlay_offset": overlay_offset,
                "overlay_size": overlay_size,
                "overlay_size_kb": round(overlay_size / 1024, 2),
                "flag": flag
            }
        else:
            return {
                "has_overlay": False,
                "overlay_offset": 0,
                "overlay_size": 0,
                "flag": ""
            }

    except Exception as e:
        return {
            "has_overlay": False,
            "overlay_offset": 0,
            "overlay_size": 0,
            "flag": f"Could not check overlay: {e}"
        }


def get_sections_risk_summary(sections_data):
    """
    Return a short summary of section-level risks.

    Parameters:
        sections_data: output from analyse_sections()

    Returns:
        dict: {total, high_risk, medium_risk, all_flags}
    """
    high  = [s for s in sections_data if s["risk"] == "HIGH"]
    med   = [s for s in sections_data if s["risk"] == "MEDIUM"]
    all_flags = []
    for s in sections_data:
        for flag in s["flags"]:
            all_flags.append(f"[{s['name']}] {flag}")

    return {
        "total":       len(sections_data),
        "high_risk":   len(high),
        "medium_risk": len(med),
        "all_flags":   all_flags
    }
