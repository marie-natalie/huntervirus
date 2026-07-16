"""
pe_metadata.py — PE header metadata, hashes, and digital signature check.
"""
import hashlib
import os
import datetime
import platform
import struct

try:
    import pefile
    PEFILE_AVAILABLE = True
except ImportError:
    PEFILE_AVAILABLE = False


# ── Hashes ────────────────────────────────────────────────────────────────────

def compute_hashes(file_path):
    md5  = hashlib.md5()
    sha1 = hashlib.sha1()
    sha256 = hashlib.sha256()
    try:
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
        return {"md5": "error", "sha1": "error", "sha256": "error", "error": str(e)}


# ── PE Metadata ───────────────────────────────────────────────────────────────

MACHINE_TYPES = {
    0x014C: "x86 (32-bit)",
    0x8664: "x64 (64-bit)",
    0x01C0: "ARM",
    0xAA64: "ARM64",
    0x0200: "IA-64 (Itanium)"
}

SUBSYSTEMS = {
    1:  "Native",
    2:  "Windows GUI",
    3:  "Windows Console",
    7:  "POSIX",
    9:  "Windows CE",
    10: "EFI Application",
    14: "Xbox",
    16: "Windows Boot Application"
}


def extract_metadata(pe, file_path):
    info   = {}
    flags  = []

    try:
        info["file_path"]  = file_path
        info["file_name"]  = os.path.basename(file_path)
        size               = os.path.getsize(file_path)
        info["file_size_b"]  = size
        info["file_size_kb"] = round(size / 1024, 2)

        # Machine / architecture
        machine = pe.FILE_HEADER.Machine
        info["machine_type"] = MACHINE_TYPES.get(machine, f"Unknown ({hex(machine)})")
        info["is_dll"]       = bool(pe.FILE_HEADER.Characteristics & 0x2000)
        info["number_of_sections"] = pe.FILE_HEADER.NumberOfSections

        # Compile timestamp
        ts = pe.FILE_HEADER.TimeDateStamp
        if ts == 0:
            info["compile_time"] = "0 (INVALID — packed or timestamp zeroed)"
            flags.append("Compile timestamp is 0 — common in packed/obfuscated files")
        elif ts == 1:
            info["compile_time"] = "1 (INVALID — likely tampered)"
            flags.append("Compile timestamp is 1 — likely tampered or manually set")
        else:
            try:
                dt = datetime.datetime.utcfromtimestamp(ts)
                now = datetime.datetime.utcnow()
                info["compile_time"] = dt.strftime("%Y-%m-%d %H:%M:%S UTC")
                if dt > now:
                    flags.append(f"Compile timestamp is in the future: {dt} — likely tampered")
                if dt.year < 2000:
                    flags.append(f"Compile timestamp is very old: {dt.year} — may be tampered")
            except Exception:
                info["compile_time"] = f"Raw: {ts}"

        # Optional header fields
        oh = pe.OPTIONAL_HEADER
        info["entry_point"]     = hex(oh.AddressOfEntryPoint)
        info["image_base"]      = hex(oh.ImageBase)
        info["subsystem"]       = SUBSYSTEMS.get(oh.Subsystem, f"Unknown ({oh.Subsystem})")
        info["linker_version"]  = f"{oh.MajorLinkerVersion}.{oh.MinorLinkerVersion}"

        # Security mitigations
        dll_chars = oh.DllCharacteristics
        mitigations = []
        if dll_chars & 0x0040:  mitigations.append("ASLR (DYNAMIC_BASE)")
        if dll_chars & 0x0100:  mitigations.append("DEP (NX_COMPAT)")
        if dll_chars & 0x4000:  mitigations.append("CFG (GUARD_CF)")
        if dll_chars & 0x0400:  mitigations.append("NO_SEH")
        info["security_features"] = mitigations

        if not mitigations:
            flags.append("No security mitigations (ASLR/DEP/CFG) — compiled without protections")

        # Entry point section
        ep_rva = oh.AddressOfEntryPoint
        ep_section = "Unknown"
        for section in pe.sections:
            sec_start = section.VirtualAddress
            sec_end   = sec_start + section.Misc_VirtualSize
            if sec_start <= ep_rva < sec_end:
                ep_section = section.Name.decode(errors="replace").rstrip("\x00").strip()
                break
        info["entry_point_section"] = ep_section

        if ep_section not in (".text", "CODE", "code", ".code", ""):
            flags.append(f"Entry point is in section '{ep_section}' — not '.text', possible packing")

        info["flags"] = flags

    except Exception as e:
        info["error"] = str(e)
        info.setdefault("flags", flags)

    return info


# ── Digital Signature ─────────────────────────────────────────────────────────

def check_signature(file_path):
    """
    Check Authenticode digital signature.
    On Windows uses PowerShell Get-AuthenticodeSignature.
    On Linux/macOS returns 'not verifiable on this platform'.
    """
    result = {
        "signed":  False,
        "valid":   False,
        "signer":  "N/A",
        "label":   "Unknown",
        "risk":    "UNKNOWN",
        "icon":    "❓"
    }

    if platform.system() == "Windows":
        try:
            import subprocess
            cmd = (
                f'powershell -Command "'
                f'$s = Get-AuthenticodeSignature -FilePath \'{file_path}\'; '
                f'Write-Output ($s.Status.ToString() + \'|\' + '
                f'$s.SignerCertificate.Subject)"'
            )
            out = subprocess.check_output(cmd, shell=True,
                                          stderr=subprocess.DEVNULL,
                                          timeout=10).decode(errors="ignore").strip()
            parts = out.split("|", 1)
            status = parts[0].strip() if parts else ""
            subject = parts[1].strip() if len(parts) > 1 else ""

            if status == "Valid":
                result.update({
                    "signed": True, "valid": True,
                    "signer": subject,
                    "label":  "Valid Authenticode signature",
                    "risk":   "CLEAN",
                    "icon":   "✅"
                })
            elif status in ("NotSigned", "UnknownError"):
                result.update({
                    "label": "Not signed",
                    "risk":  "MEDIUM",
                    "icon":  "⚠️"
                })
            else:
                result.update({
                    "label": f"Signature status: {status}",
                    "risk":  "HIGH",
                    "icon":  "❌",
                    "signer": subject
                })
        except Exception as e:
            result["label"] = f"Signature check failed: {e}"
            result["risk"]  = "UNKNOWN"
    else:
        # Linux / macOS — pefile can check for signature directory entry
        try:
            pe = pefile.PE(file_path, fast_load=False)
            pe.parse_data_directories()
            security_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[4]
            has_sig_entry = security_dir.VirtualAddress != 0 and security_dir.Size != 0
            if has_sig_entry:
                result.update({
                    "signed": True,
                    "label":  "Signature directory present (full verification requires Windows)",
                    "risk":   "LOW",
                    "icon":   "🔏"
                })
            else:
                result.update({
                    "label": "Not signed (no signature directory)",
                    "risk":  "MEDIUM",
                    "icon":  "⚠️"
                })
        except Exception:
            result.update({
                "label": "Signature check not available on this platform",
                "risk":  "UNKNOWN",
                "icon":  "❓"
            })

    return result
