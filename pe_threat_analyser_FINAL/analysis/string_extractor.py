"""
string_extractor.py
-------------------
Extracts printable ASCII and Unicode strings from a PE binary,
then flags suspicious patterns such as URLs, IP addresses,
registry keys, Windows commands, and blacklisted keywords.

Usage:
    from analysis.string_extractor import extract_strings, BLACKLISTED_STRINGS
"""

import re

# ─────────────────────────────────────────────────────────────────────────────
# REGEX PATTERNS FOR SUSPICIOUS STRING TYPES
# ─────────────────────────────────────────────────────────────────────────────

SUSPICIOUS_PATTERNS = {
    "URLs / Web Addresses": {
        "pattern": r'https?://[^\s<>"{}|\\^`\[\]\x00-\x1f]{4,}',
        "risk": "HIGH",
        "description": "Hardcoded web addresses - may indicate C2 servers or download URLs"
    },
    "IP Addresses": {
        "pattern": r'\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b',
        "risk": "HIGH",
        "description": "Hardcoded IP addresses - may be C2 server addresses"
    },
    "Registry Keys": {
        "pattern": r'(?:HKEY_LOCAL_MACHINE|HKLM|HKEY_CURRENT_USER|HKCU|HKEY_CLASSES_ROOT|HKCR|HKEY_USERS|HKU)[\\\/][^\x00\n\r]{3,}',
        "risk": "MEDIUM",
        "description": "Registry key paths - indicates registry manipulation"
    },
    "Windows File Paths": {
        "pattern": r'[A-Za-z]:\\[^\x00\n\r"<>|?*]{4,}',
        "risk": "MEDIUM",
        "description": "Hardcoded file system paths"
    },
    "Windows Commands": {
        "pattern": r'(?:cmd(?:\.exe)?|powershell(?:\.exe)?|wscript|cscript|mshta|rundll32|regsvr32|certutil|bitsadmin)[^\x00\n\r]{0,100}',
        "risk": "HIGH",
        "description": "Command-line tool references - may indicate shell execution"
    },
    "Email Addresses": {
        "pattern": r'[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}',
        "risk": "LOW",
        "description": "Email addresses embedded in the binary"
    },
    "Base64 Encoded Strings": {
        "pattern": r'[A-Za-z0-9+/]{40,}={0,2}',
        "risk": "HIGH",
        "description": "Long Base64 strings - often used to hide payloads or obfuscate commands"
    },
    "Onion / Dark Web Addresses": {
        "pattern": r'[a-z2-7]{16,56}\.onion',
        "risk": "CRITICAL",
        "description": "Tor hidden service addresses - strong indicator of malicious activity"
    },
    "Bitcoin / Crypto Wallets": {
        "pattern": r'\b(?:[13][a-km-zA-HJ-NP-Z1-9]{25,34}|bc1[a-z0-9]{39,59})\b',
        "risk": "HIGH",
        "description": "Cryptocurrency wallet addresses - indicator of ransomware"
    },
    "PowerShell Commands": {
        "pattern": r'(?:-[Ee]nc(?:odedCommand)?|-[Ww]indowStyle\s+[Hh]idden|-[Ee]xecutionPolicy\s+[Bb]ypass|IEX\s*\(|Invoke-Expression|DownloadString|WebClient)',
        "risk": "CRITICAL",
        "description": "PowerShell obfuscation and download cradle patterns"
    }
}

# ─────────────────────────────────────────────────────────────────────────────
# BLACKLISTED KEYWORD STRINGS
# Direct string matches that are strongly associated with malware
# ─────────────────────────────────────────────────────────────────────────────

BLACKLISTED_STRINGS = [
    # Ransomware indicators
    "your files have been encrypted",
    "bitcoin",
    "send payment",
    "decrypt",
    "ransom",
    "your documents, photos",
    "pay within",
    "wallet address",

    # Credential / privilege
    "mimikatz",
    "sekurlsa",
    "lsadump",
    "hashdump",
    "pass the hash",

    # Attack frameworks
    "metasploit",
    "meterpreter",
    "cobalt strike",
    "empire",
    "covenant",

    # Shellcode / injection
    "shellcode",
    "payload",
    "inject",
    "reflective",

    # Destruction / evasion
    "vssadmin delete shadows",
    "bcdedit /set",
    "wbadmin delete",
    "taskkill /f",
    "net user /add",
    "net localgroup administrators",

    # System paths commonly abused
    "\\appdata\\roaming\\",
    "\\temp\\",
    "\\windows\\system32\\",
    "svchost.exe",

    # Anti-analysis strings
    "sandboxie",
    "virtualbox",
    "vmware",
    "wireshark",
    "processhacker",
    "x64dbg",
    "ollydbg"
]


# ─────────────────────────────────────────────────────────────────────────────
# MAIN EXTRACTION FUNCTION
# ─────────────────────────────────────────────────────────────────────────────

def extract_strings(file_path, min_length=5):
    """
    Extract printable strings from a binary file and flag suspicious ones.

    Parameters:
        file_path (str): Path to the PE file.
        min_length (int): Minimum string length to extract (default 5).

    Returns:
        dict with keys:
            pattern_matches  - {category: [strings]}
            blacklist_hits   - [{string, matched_keyword}]
            total_strings    - int total strings found
            unique_strings   - int unique strings
            all_strings      - list of all extracted strings (capped at 2000)
    """
    pattern_matches = {cat: [] for cat in SUSPICIOUS_PATTERNS}
    blacklist_hits  = []
    all_strings     = []

    try:
        with open(file_path, "rb") as f:
            data = f.read()
    except Exception as e:
        return {
            "error": str(e),
            "pattern_matches": pattern_matches,
            "blacklist_hits": [],
            "total_strings": 0,
            "unique_strings": 0,
            "all_strings": []
        }

    # ── Extract ASCII strings ──────────────────────────────────────────────
    ascii_re = re.compile(
        rb'[ -~]{' + str(min_length).encode() + rb',}'
    )
    ascii_strings = [s.decode("ascii", errors="ignore")
                     for s in ascii_re.findall(data)]

    # ── Extract Unicode (UTF-16 LE) strings ───────────────────────────────
    unicode_re = re.compile(
        rb'(?:[ -~]\x00){' + str(min_length).encode() + rb',}'
    )
    unicode_strings = []
    for match in unicode_re.findall(data):
        try:
            decoded = match.decode("utf-16-le", errors="ignore").strip()
            if decoded:
                unicode_strings.append(decoded)
        except Exception:
            pass

    combined = ascii_strings + unicode_strings
    all_strings = list(dict.fromkeys(combined))[:2000]  # deduplicate, cap at 2000

    # ── Match against suspicious patterns ─────────────────────────────────
    for string in all_strings:
        for category, pdata in SUSPICIOUS_PATTERNS.items():
            try:
                if re.search(pdata["pattern"], string, re.IGNORECASE):
                    if string not in pattern_matches[category]:
                        pattern_matches[category].append(string)
            except re.error:
                pass

    # ── Match against blacklisted keywords ────────────────────────────────
    string_blob = "\n".join(all_strings).lower()
    for keyword in BLACKLISTED_STRINGS:
        if keyword.lower() in string_blob:
            # Find the actual string(s) containing this keyword
            for s in all_strings:
                if keyword.lower() in s.lower():
                    # Avoid duplicate entries for same keyword
                    if not any(
                        h["matched_keyword"] == keyword and h["string"] == s
                        for h in blacklist_hits
                    ):
                        blacklist_hits.append({
                            "string": s[:200],       # cap length for display
                            "matched_keyword": keyword
                        })
                    break  # one example per keyword is enough

    return {
        "pattern_matches": pattern_matches,
        "blacklist_hits":  blacklist_hits,
        "total_strings":   len(combined),
        "unique_strings":  len(all_strings),
        "all_strings":     all_strings
    }


def get_strings_risk_score(strings_result):
    """
    Calculate a risk contribution score from string analysis.

    Parameters:
        strings_result: output from extract_strings()

    Returns:
        int: score (0–40, to be added to the overall suspicion score)
    """
    score = 0
    pm = strings_result.get("pattern_matches", {})

    risk_weights = {
        "Onion / Dark Web Addresses": 15,
        "PowerShell Commands": 12,
        "Bitcoin / Crypto Wallets": 12,
        "URLs / Web Addresses": 8,
        "IP Addresses": 6,
        "Base64 Encoded Strings": 6,
        "Windows Commands": 5,
        "Registry Keys": 4,
        "Windows File Paths": 2,
        "Email Addresses": 1,
    }

    for category, weight in risk_weights.items():
        if pm.get(category):
            score += weight

    # Blacklist hits
    score += min(len(strings_result.get("blacklist_hits", [])) * 3, 15)

    return min(score, 40)   # cap contribution at 40
