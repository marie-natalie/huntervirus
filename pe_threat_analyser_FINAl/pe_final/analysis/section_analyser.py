"""
section_analyser.py
Analyses PE sections for entropy, suspicious flags, and known packers.
"""
import math

# Known packer section names
PACKER_SECTION_NAMES = {
    "UPX0":     ("UPX", "UPX packer — free open-source PE packer"),
    "UPX1":     ("UPX", "UPX packer — free open-source PE packer"),
    "UPX2":     ("UPX", "UPX packer — free open-source PE packer"),
    ".UPX0":    ("UPX", "UPX packer — free open-source PE packer"),
    ".UPX1":    ("UPX", "UPX packer — free open-source PE packer"),
    ".MPRESS1": ("MPRESS", "MPRESS packer"),
    ".MPRESS2": ("MPRESS", "MPRESS packer"),
    ".aspack":  ("ASPack", "ASPack commercial PE compressor"),
    ".adata":   ("ASPack", "ASPack commercial PE compressor"),
    ".petite":  ("Petite", "Petite PE packer"),
    "PEtite":   ("Petite", "Petite PE packer"),
    ".nsp0":    ("NsPack", "NsPack PE compressor"),
    ".nsp1":    ("NsPack", "NsPack PE compressor"),
    ".themida": ("Themida", "Themida commercial protector — strong anti-debugging"),
    ".vmp0":    ("VMProtect", "VMProtect — virtualises code to resist analysis"),
    ".vmp1":    ("VMProtect", "VMProtect — virtualises code to resist analysis"),
}

STANDARD_SECTION_DESCRIPTIONS = {
    ".text":   "Executable code",
    ".data":   "Initialised global/static data",
    ".rdata":  "Read-only data (strings, constants)",
    ".bss":    "Uninitialised data",
    ".rsrc":   "Resources (icons, dialogs, version info)",
    ".reloc":  "Relocation table",
    ".idata":  "Import directory",
    ".edata":  "Export directory",
    ".pdata":  "Exception handling data",
    ".tls":    "Thread-local storage",
    ".debug":  "Debug information",
}


def calculate_entropy(data):
    if not data:
        return 0.0
    freq = {}
    for b in data:
        freq[b] = freq.get(b, 0) + 1
    entropy = 0.0
    length  = len(data)
    for count in freq.values():
        p = count / length
        entropy -= p * math.log2(p)
    return entropy


def entropy_risk(entropy):
    if entropy < 5.0:
        return "NORMAL"
    elif entropy < 6.5:
        return "LOW"
    elif entropy < 7.0:
        return "MEDIUM"
    else:
        return "HIGH"


def analyse_sections(pe):
    results = []
    for section in pe.sections:
        name = section.Name.decode(errors="replace").rstrip("\x00").strip()
        data = section.get_data()
        ent  = calculate_entropy(data)
        risk = entropy_risk(ent)

        chars = section.Characteristics
        readable   = bool(chars & 0x40000000)
        writable   = bool(chars & 0x80000000)
        executable = bool(chars & 0x20000000)

        flags = []
        if ent > 7.0:
            flags.append(f"Very high entropy ({ent:.2f}) — likely packed or encrypted")
        elif ent > 6.5:
            flags.append(f"Elevated entropy ({ent:.2f}) — possible compression")
        if writable and executable:
            flags.append("Section is both Writable and Executable (W^X violation) — shellcode risk")
        if name in PACKER_SECTION_NAMES:
            pname, pdesc = PACKER_SECTION_NAMES[name]
            flags.append(f"Section name matches known packer: {pname}")

        results.append({
            "name":            name,
            "raw_size_kb":     round(section.SizeOfRawData / 1024, 1),
            "virtual_size_kb": round(section.Misc_VirtualSize / 1024, 1),
            "entropy":         round(ent, 4),
            "risk":            risk,
            "readable":        readable,
            "writable":        writable,
            "executable":      executable,
            "flags":           flags,
            "standard_desc":   STANDARD_SECTION_DESCRIPTIONS.get(name, "Non-standard section name")
        })
    return results


def detect_packer(pe):
    found = []
    seen  = set()
    for section in pe.sections:
        name = section.Name.decode(errors="replace").rstrip("\x00").strip()
        if name in PACKER_SECTION_NAMES:
            pname, pdesc = PACKER_SECTION_NAMES[name]
            if pname not in seen:
                found.append({
                    "name":        pname,
                    "description": pdesc,
                    "evidence":    f"Section '{name}' matches packer signature"
                })
                seen.add(pname)
    return found


def check_overlay(pe, file_path):
    try:
        import os
        file_size = os.path.getsize(file_path)
        last_section_end = 0
        for section in pe.sections:
            end = section.PointerToRawData + section.SizeOfRawData
            if end > last_section_end:
                last_section_end = end
        overlay_size = file_size - last_section_end
        if overlay_size > 512:
            return {
                "has_overlay":  True,
                "overlay_size": overlay_size,
                "flag": (f"Overlay detected: {overlay_size} bytes appended after last section "
                         f"— may contain additional payload, config data, or dropper content")
            }
    except Exception:
        pass
    return {"has_overlay": False}


def get_sections_risk_summary(sections_list):
    all_flags = []
    for s in sections_list:
        all_flags.extend(s.get("flags", []))
    return {"all_flags": all_flags}
