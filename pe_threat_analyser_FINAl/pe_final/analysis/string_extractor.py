"""
string_extractor.py
Extracts and categorises suspicious strings from PE file binary content.
"""
import re
import os

BLACKLIST_KEYWORDS = [
    "mimikatz", "sekurlsa", "lsadump", "kerberos", "pass-the-hash",
    "vssadmin", "bcdedit", "wbadmin", "shadowcopy",
    "ransomware", "encrypt", "decrypt", "ransom",
    "keylogger", "keylog", "hookapi",
    "shellcode", "metasploit", "meterpreter", "cobalt strike",
    "powershell -enc", "powershell -e ", "-windowstyle hidden",
    "iex(", "invoke-expression", "downloadstring",
    "net user /add", "net localgroup administrators",
    "reg add", "schtasks /create",
    "certutil -decode", "bitsadmin /transfer"
]

PATTERNS = {
    "URLs / Web Addresses": re.compile(
        r'https?://[a-zA-Z0-9\-._~:/?#\[\]@!$&\'()*+,;=%]{6,}', re.IGNORECASE),
    "IP Addresses": re.compile(
        r'\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}'
        r'(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b'),
    "Windows Registry Keys": re.compile(
        r'(?:HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|HKLM|HKCU)\\'
        r'[A-Za-z0-9\\_ ]+', re.IGNORECASE),
    "Shell Commands": re.compile(
        r'(?:cmd\.exe|powershell|wscript|cscript|mshta|rundll32|'
        r'regsvr32|certutil|bitsadmin|wmic|net\.exe|netsh|'
        r'sc\.exe|schtasks|at\.exe|bash\.exe)'
        r'[^\x00\n\r]{0,120}', re.IGNORECASE),
    "File Paths": re.compile(
        r'[A-Za-z]:\\(?:[^<>:"/\\|?*\x00-\x1f]+\\)*'
        r'[^<>:"/\\|?*\x00-\x1f]*\.(?:exe|dll|bat|ps1|vbs|sys|tmp|dat)',
        re.IGNORECASE),
    "Base64 Encoded Strings": re.compile(
        r'[A-Za-z0-9+/]{60,}={0,2}'),
    "Onion / Dark Web Addresses": re.compile(
        r'[a-z2-7]{16,56}\.onion', re.IGNORECASE),
    "Crypto Wallet Addresses": re.compile(
        r'\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b|'   # Bitcoin
        r'\b0x[a-fA-F0-9]{40}\b|'                  # Ethereum
        r'\bT[A-Za-z1-9]{33}\b'                    # TRON
    ),
    "Email Addresses": re.compile(
        r'\b[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}\b'),
}


def _extract_ascii_strings(data, min_length=6):
    pattern = re.compile(b'[\x20-\x7E]{' + str(min_length).encode() + b',}')
    return [m.group().decode('ascii', errors='ignore')
            for m in pattern.finditer(data)]


def _extract_unicode_strings(data, min_length=6):
    pattern = re.compile(
        b'(?:[\x20-\x7E]\x00){' + str(min_length).encode() + b',}')
    results = []
    for m in pattern.finditer(data):
        try:
            s = m.group().decode('utf-16-le', errors='ignore').strip('\x00')
            if len(s) >= min_length:
                results.append(s)
        except Exception:
            pass
    return results


def extract_strings(file_path):
    try:
        with open(file_path, 'rb') as f:
            data = f.read()
    except Exception as e:
        return {"error": str(e)}

    ascii_strings   = _extract_ascii_strings(data)
    unicode_strings = _extract_unicode_strings(data)
    all_strings     = ascii_strings + unicode_strings
    unique_strings  = list(dict.fromkeys(all_strings))

    pattern_matches = {}
    for category, pattern in PATTERNS.items():
        found = []
        for s in unique_strings:
            matches = pattern.findall(s)
            for m in matches:
                if m not in found:
                    found.append(m)
        pattern_matches[category] = found

    blacklist_hits = []
    for s in unique_strings:
        s_lower = s.lower()
        for keyword in BLACKLIST_KEYWORDS:
            if keyword in s_lower:
                blacklist_hits.append({
                    "matched_keyword": keyword,
                    "string": s[:120]
                })
                break

    return {
        "total_strings":   len(all_strings),
        "unique_strings":  len(unique_strings),
        "pattern_matches": pattern_matches,
        "blacklist_hits":  blacklist_hits
    }


def get_strings_risk_score(strings_result):
    if not strings_result or "error" in strings_result:
        return 0
    score = 0
    pm = strings_result.get("pattern_matches", {})
    score += min(len(pm.get("Shell Commands", [])), 3) * 2
    score += min(len(pm.get("Onion / Dark Web Addresses", [])), 2) * 3
    score += min(len(pm.get("Base64 Encoded Strings", [])), 2) * 1
    score += min(len(strings_result.get("blacklist_hits", [])), 5) * 2
    return score
