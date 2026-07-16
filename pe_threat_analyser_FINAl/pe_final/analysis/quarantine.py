"""
quarantine.py
Quarantine engine — moves flagged files to a locked folder,
strips execute permissions, and maintains a quarantine log.
"""
import os, sys, json, shutil, stat, datetime, platform

class QuarantineEngine:
    DEFAULT_DIR = os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "quarantine")
    LOG_FILE = os.path.join(DEFAULT_DIR, "quarantine_log.json")

    def __init__(self, quarantine_dir=None):
        self.quarantine_dir = quarantine_dir or self.DEFAULT_DIR
        os.makedirs(self.quarantine_dir, exist_ok=True)
        self._ensure_log()

    def _ensure_log(self):
        if not os.path.exists(self.LOG_FILE):
            with open(self.LOG_FILE, "w") as f:
                json.dump({"quarantined": []}, f, indent=2)

    def _read_log(self):
        try:
            with open(self.LOG_FILE, "r") as f:
                return json.load(f)
        except Exception:
            return {"quarantined": []}

    def _write_log(self, data):
        with open(self.LOG_FILE, "w") as f:
            json.dump(data, f, indent=2, default=str)

    def is_hash_quarantined(self, sha256):
        return any(e.get("sha256") == sha256
                   for e in self._read_log()["quarantined"])

    def get_quarantine_list(self):
        return self._read_log().get("quarantined", [])

    def quarantine_file(self, file_path, sha256, verdict="MALICIOUS", score=0):
        if not os.path.isfile(file_path):
            return {"success": False, "message": f"File not found: {file_path}", "entry": {}}
        if self.is_hash_quarantined(sha256):
            return {"success": False,
                    "message": f"Hash {sha256[:16]}... already quarantined.", "entry": {}}

        original_name = os.path.basename(file_path)
        ts_str        = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        q_filename    = f"{original_name}.{score}pts.{ts_str}.quarantined"
        q_path        = os.path.join(self.quarantine_dir, q_filename)

        try:
            self._strip_exec(file_path)
            shutil.copy2(file_path, q_path)
            
            self._strip_exec(q_path)
            self._make_readonly(q_path)

            meta = {
                "original_path":   file_path,
                "original_name":   original_name,
                "quarantine_path": q_path,
                "sha256":          sha256,
                "verdict":         verdict,
                "score":           score,
                "quarantined_at":  datetime.datetime.now().isoformat(),
                "platform":        platform.system(),
                "restored":        False
            }
            with open(q_path + ".meta", "w") as f:
                json.dump(meta, f, indent=2)

            log = self._read_log()
            log["quarantined"].append(meta)
            self._write_log(log)

            return {
                "success":         True,
                "quarantine_path": q_path,
                "message": (
                    f"File quarantined successfully.\n"
                    f"Original: {file_path}\n"
                    f"Quarantined to: {q_path}\n"
                    f"Execute permissions removed — file cannot be run."
                ),
                "entry": meta
            }
        except PermissionError as e:
            return {"success": False,
                    "message": f"Permission denied.\nTry running as Administrator.\n{e}",
                    "entry": {}}
        except Exception as e:
            return {"success": False, "message": f"Quarantine failed: {e}", "entry": {}}

    def restore_file(self, sha256, restore_path=None):
        log   = self._read_log()
        entry = next((e for e in log["quarantined"]
                      if e.get("sha256") == sha256 and not e.get("restored")), None)
        if not entry:
            return {"success": False,
                    "message": "Not found in quarantine log or already restored.",
                    "restored_path": ""}

        q_path = entry.get("quarantine_path", "")
        if not os.path.isfile(q_path):
            return {"success": False,
                    "message": f"Quarantined file missing at:\n{q_path}",
                    "restored_path": ""}

        dest = restore_path or entry.get("original_path", "")
        try:
            self._restore_perms(q_path)
            shutil.move(q_path, dest)
            meta_path = q_path + ".meta"
            if os.path.exists(meta_path):
                os.remove(meta_path)
            for e in log["quarantined"]:
                if e.get("sha256") == sha256:
                    e["restored"]    = True
                    e["restored_at"] = datetime.datetime.now().isoformat()
                    e["restored_to"] = dest
            self._write_log(log)
            return {
                "success":      True,
                "message":      f"Restored to:\n{dest}\n\n⚠ WARNING: This file was previously flagged as malicious.",
                "restored_path": dest
            }
        except Exception as e:
            return {"success": False, "message": f"Restore failed: {e}", "restored_path": ""}

        try:
            os.remove(file_path)
        except Exception:
            pass  # Defender may still hold it — the copy in quarantine is what matters

    def delete_permanently(self, sha256):
        log   = self._read_log()
        entry = next((e for e in log["quarantined"]
                      if e.get("sha256") == sha256), None)
        if not entry:
            return {"success": False, "message": "Hash not found in quarantine log."}
        q_path = entry.get("quarantine_path", "")
        try:
            if os.path.isfile(q_path):
                self._restore_perms(q_path)
                os.remove(q_path)
            meta = q_path + ".meta"
            if os.path.exists(meta):
                os.remove(meta)
            log["quarantined"] = [e for e in log["quarantined"]
                                  if e.get("sha256") != sha256]
            self._write_log(log)
            return {"success": True,
                    "message": f"Permanently deleted.\nSHA256: {sha256}\nThis cannot be undone."}
        except Exception as e:
            return {"success": False, "message": f"Delete failed: {e}"}

    def _strip_exec(self, path):
        if platform.system() == "Windows":
            try:
                import subprocess
                subprocess.run(["icacls", path, "/deny", "Everyone:(X)"],
                               capture_output=True, timeout=10)
            except Exception:
                pass
        else:
            try:
                mode = os.stat(path).st_mode
                os.chmod(path, mode & ~(stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH))
            except Exception:
                pass

    def _make_readonly(self, path):
        try:
            if platform.system() == "Windows":
                import subprocess
                subprocess.run(["attrib", "+R", path], capture_output=True, timeout=10)
            else:
                os.chmod(path, stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)
        except Exception:
            pass

    def _restore_perms(self, path):
        try:
            if platform.system() == "Windows":
                import subprocess
                subprocess.run(["attrib", "-R", path], capture_output=True, timeout=10)
                subprocess.run(["icacls", path, "/remove:d", "Everyone"],
                               capture_output=True, timeout=10)
            else:
                os.chmod(path, stat.S_IRUSR | stat.S_IWUSR | stat.S_IRGRP | stat.S_IROTH)
        except Exception:
            pass
