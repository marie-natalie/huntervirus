"""
pe_metadata.py
--------------
Extracts PE file header metadata, multiple hash types,
digital signature status, and compilation timestamp analysis.

Usage:
    from analysis.pe_metadata import extract_metadata, compute_hashes, check_signature
"""

import os
import hashlib
import datetime
import subprocess


# ─────────────────────────────────────────────────────────────────────────────
# HASH COMPUTATION
# ─────────────────────────────────────────────────────────────────────────────

def compute_hashes(file_path):
    """
    Compute MD5, SHA1, and SHA256 hashes of a file.

    Parameters:
        file_path (str): Path to the file.

    Returns:
        dict: {md5, sha1, sha256} or {error}
    """
    try:
        md5    = hashlib.md5()
        sha1   = hashlib.sha1()
        sha256 = hashlib.sha256()

        with open(file_path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                md5.update(chunk)
                sha1.update(chunk)
                sha256.update(chunk)

        return {
            "md5":    md5.hexdigest(),
            "sha1":   sha1.hexdigest(),
            "sha256": sha256.hexdigest()
        }
    except Exception as e:
        return {"error": str(e)}


# ─────────────────────────────────────────────────────────────────────────────
# PE HEADER METADATA
# ─────────────────────────────────────────────────────────────────────────────

MACHINE_TYPES = {
    0x014C: "x86 (32-bit Intel)",
    0x8664: "x64 (64-bit AMD/Intel)",
    0x01C0: "ARM (32-bit)",
    0xAA64: "ARM64 (64-bit)",
    0x0200: "Intel Itanium (IA-64)",
    0x01F0: "PowerPC"
}

SUBSYSTEM_TYPES = {
    0:  "Unknown",
    1:  "Native (driver / kernel mode)",
    2:  "Windows GUI application",
    3:  "Windows Console (CUI) application",
    5:  "OS/2 Console",
    7:  "POSIX Console",
    9:  "Windows CE GUI",
    10: "EFI Application",
    11: "EFI Boot Service Driver",
    12: "EFI Runtime Driver",
    14: "Xbox",
    16: "Windows Boot Application"
}


def extract_metadata(pe, file_path):
    """
    Extract comprehensive metadata from a PE file.

    Parameters:
        pe:        pefile.PE object
        file_path: path to the file on disk

    Returns:
        dict with all metadata fields and anomaly flags
    """
    result = {}
    flags  = []

    # ── Basic file info ────────────────────────────────────────────────────
    file_size = os.path.getsize(file_path)
    result["file_name"]    = os.path.basename(file_path)
    result["file_path"]    = file_path
    result["file_size_b"]  = file_size
    result["file_size_kb"] = round(file_size / 1024, 2)
    result["file_size_mb"] = round(file_size / (1024 * 1024), 4)

    # ── Architecture ──────────────────────────────────────────────────────
    machine = pe.FILE_HEADER.Machine
    result["machine_type"] = MACHINE_TYPES.get(
        machine, f"Unknown (0x{machine:04X})"
    )
    result["machine_raw"]  = f"0x{machine:04X}"

    # ── Subsystem (GUI vs Console vs Driver) ──────────────────────────────
    subsystem = pe.OPTIONAL_HEADER.Subsystem
    result["subsystem"] = SUBSYSTEM_TYPES.get(
        subsystem, f"Unknown ({subsystem})"
    )

    # Flag driver-mode files
    if subsystem == 1:
        flags.append(
            "NATIVE/KERNEL subsystem - this is a device driver or kernel component"
        )

    # ── Compilation Timestamp ─────────────────────────────────────────────
    timestamp = pe.FILE_HEADER.TimeDateStamp
    result["timestamp_raw"] = timestamp

    try:
        compile_dt = datetime.datetime.utcfromtimestamp(timestamp)
        result["compile_time"] = compile_dt.strftime("%Y-%m-%d %H:%M:%S UTC")
        result["compile_year"] = compile_dt.year

        now = datetime.datetime.utcnow()
        if compile_dt > now:
            flags.append(
                f"FUTURE TIMESTAMP: compile time is {compile_dt.strftime('%Y-%m-%d')} "
                f"which is in the future - timestamp has been manipulated"
            )
        elif compile_dt.year < 1995:
            flags.append(
                f"VERY OLD TIMESTAMP ({compile_dt.year}) - "
                f"likely fake/zeroed to avoid detection"
            )
        elif compile_dt.year < 2000:
            flags.append(
                f"SUSPICIOUS TIMESTAMP ({compile_dt.year}) - "
                f"predates modern Windows, possibly manipulated"
            )

    except (OSError, OverflowError, ValueError):
        result["compile_time"] = "Invalid / Could not parse"
        result["compile_year"] = None
        flags.append("INVALID TIMESTAMP - could not be parsed, likely manipulated")

    # ── Entry Point ───────────────────────────────────────────────────────
    ep = pe.OPTIONAL_HEADER.AddressOfEntryPoint
    image_base = pe.OPTIONAL_HEADER.ImageBase
    result["entry_point"]     = f"0x{ep:08X}"
    result["image_base"]      = f"0x{image_base:08X}"
    result["entry_point_abs"] = f"0x{(image_base + ep):016X}"

    # Check if entry point is in a named section
    ep_section = None
    for section in pe.sections:
        sec_start = section.VirtualAddress
        sec_end   = sec_start + section.Misc_VirtualSize
        if sec_start <= ep < sec_end:
            ep_section = section.Name.decode(errors="replace").rstrip("\x00")
            break

    result["entry_point_section"] = ep_section or "Not found in any section"

    if ep_section and ep_section.lower() not in [".text", "code", "CODE"]:
        flags.append(
            f"ENTRY POINT in section '{ep_section}' rather than .text - "
            f"unusual, may indicate packing or injection"
        )

    # ── Linker Version ────────────────────────────────────────────────────
    lmajor = pe.OPTIONAL_HEADER.MajorLinkerVersion
    lminor = pe.OPTIONAL_HEADER.MinorLinkerVersion
    result["linker_version"] = f"{lmajor}.{lminor}"

    # ── Number of sections ────────────────────────────────────────────────
    num_sections = pe.FILE_HEADER.NumberOfSections
    result["number_of_sections"] = num_sections

    if num_sections > 10:
        flags.append(
            f"LARGE NUMBER OF SECTIONS ({num_sections}) - "
            f"normal PE files have 3-6 sections"
        )
    elif num_sections == 0:
        flags.append("ZERO SECTIONS - severely malformed PE file")

    # ── Characteristics flags ─────────────────────────────────────────────
    chars = pe.FILE_HEADER.Characteristics
    char_flags = []
    if chars & 0x0002: char_flags.append("Executable")
    if chars & 0x0020: char_flags.append("Large address aware")
    if chars & 0x0100: char_flags.append("32-bit word machine")
    if chars & 0x0200: char_flags.append("Debug info stripped")
    if chars & 0x2000: char_flags.append("DLL")

    result["characteristics"] = char_flags
    result["is_dll"] = bool(chars & 0x2000)

    # ── DLL characteristics (ASLR, DEP, etc.) ────────────────────────────
    dll_chars = pe.OPTIONAL_HEADER.DllCharacteristics
    security_features = []
    if dll_chars & 0x0040: security_features.append("ASLR (Dynamic Base)")
    if dll_chars & 0x0100: security_features.append("DEP / NX (No Execute)")
    if dll_chars & 0x0400: security_features.append("No SEH")
    if dll_chars & 0x0800: security_features.append("Force Integrity Check")
    if dll_chars & 0x4000: security_features.append("CFG (Control Flow Guard)")

    result["security_features"] = security_features

    if not security_features:
        flags.append(
            "NO SECURITY MITIGATIONS: file was compiled without ASLR, DEP or CFG - "
            "may be an older or deliberately weakened executable"
        )

    result["flags"] = flags
    return result


# ─────────────────────────────────────────────────────────────────────────────
# DIGITAL SIGNATURE CHECK
# ─────────────────────────────────────────────────────────────────────────────

SIGNATURE_STATUS = {
    "Valid": {
        "label": "VALID - Signed by a trusted publisher",
        "risk": "LOW",
        "color": "#00AA00",
        "icon": "✅"
    },
    "NotSigned": {
        "label": "NOT SIGNED - No digital signature present",
        "risk": "MEDIUM",
        "color": "#FFA500",
        "icon": "⚠️"
    },
    "HashMismatch": {
        "label": "HASH MISMATCH - File has been tampered with since signing!",
        "risk": "CRITICAL",
        "color": "#FF0000",
        "icon": "🚨"
    },
    "NotTrusted": {
        "label": "UNTRUSTED - Signature exists but certificate is not trusted",
        "risk": "HIGH",
        "color": "#FF4500",
        "icon": "🔴"
    },
    "Incompatible": {
        "label": "INCOMPATIBLE - Signature cannot be verified on this system",
        "risk": "MEDIUM",
        "color": "#FFA500",
        "icon": "⚠️"
    },
    "UnknownError": {
        "label": "UNKNOWN - Signature verification encountered an error",
        "risk": "MEDIUM",
        "color": "#FFA500",
        "icon": "⚠️"
    }
}


def check_signature(file_path):
    """
    Check Authenticode digital signature using PowerShell.
    Works on Windows only; returns 'N/A' gracefully on other platforms.

    Parameters:
        file_path (str): Path to the PE file.

    Returns:
        dict: {status, label, risk, color, icon, signer, timestamp}
    """
    import platform

    if platform.system() != "Windows":
        return {
            "status":    "N/A",
            "label":     "Signature check requires Windows",
            "risk":      "UNKNOWN",
            "color":     "#888888",
            "icon":      "ℹ️",
            "signer":    "N/A",
            "timestamp": "N/A"
        }

    try:
        ps_cmd = (
            f'$sig = Get-AuthenticodeSignature "{file_path}"; '
            f'Write-Output ($sig.Status.ToString() + "|" + '
            f'$sig.SignerCertificate.Subject + "|" + '
            f'$sig.TimeStamperCertificate.NotBefore)'
        )
        result = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps_cmd],
            capture_output=True, text=True, timeout=15
        )
        output = result.stdout.strip().split("|")
        status    = output[0] if len(output) > 0 else "UnknownError"
        signer    = output[1] if len(output) > 1 else "N/A"
        sig_time  = output[2] if len(output) > 2 else "N/A"

        status_info = SIGNATURE_STATUS.get(status, {
            "label": f"Status: {status}",
            "risk":  "UNKNOWN",
            "color": "#888888",
            "icon":  "⚠️"
        })

        return {
            "status":    status,
            "label":     status_info["label"],
            "risk":      status_info["risk"],
            "color":     status_info["color"],
            "icon":      status_info["icon"],
            "signer":    signer.strip() if signer else "N/A",
            "timestamp": sig_time.strip() if sig_time else "N/A"
        }

    except subprocess.TimeoutExpired:
        return {
            "status": "Timeout",
            "label":  "Signature check timed out",
            "risk":   "UNKNOWN", "color": "#888888",
            "icon":   "⚠️", "signer": "N/A", "timestamp": "N/A"
        }
    except FileNotFoundError:
        return {
            "status": "NoPowerShell",
            "label":  "PowerShell not found - cannot check signature",
            "risk":   "UNKNOWN", "color": "#888888",
            "icon":   "ℹ️", "signer": "N/A", "timestamp": "N/A"
        }
    except Exception as e:
        return {
            "status": "Error",
            "label":  f"Error checking signature: {e}",
            "risk":   "UNKNOWN", "color": "#888888",
            "icon":   "⚠️", "signer": "N/A", "timestamp": "N/A"
        }
