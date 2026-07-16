/**
 * background.js — PE Threat Checker
 * Monitors downloads of executable files and checks them via VirusTotal.
 */

const EXECUTABLE_EXTENSIONS = [
  ".exe", ".dll", ".sys", ".drv", ".scr", ".msi", ".bat", ".cmd", ".ps1"
];

const VT_URL = "https://www.virustotal.com/vtapi/v2/file/report";

chrome.runtime.onInstalled.addListener(() => {
  chrome.storage.sync.set({
    vtApiKey: "", autoBlock: true, notifyClean: false, checkedFiles: []
  });
});

chrome.downloads.onChanged.addListener(async (delta) => {
  if (!delta.state || delta.state.current !== "complete") return;

  const [download] = await chrome.downloads.search({ id: delta.id });
  if (!download) return;

  const fname = download.filename.toLowerCase();
  if (!EXECUTABLE_EXTENSIONS.some(ext => fname.endsWith(ext))) return;

  const { vtApiKey, autoBlock } = await chrome.storage.sync.get(["vtApiKey", "autoBlock"]);
  const shortname = download.filename.split(/[\\/]/).pop();

  if (!vtApiKey) {
    notify("⚠️ PE Threat Checker — No API Key",
      `Downloaded: ${shortname}\nSet your VirusTotal API key in the extension popup.`);
    return;
  }

  notify("🔍 Checking Download…", `Scanning ${shortname} against VirusTotal…`);

  const result = await queryVT(download.url, vtApiKey);

  if (result.error) {
    notify("⚠️ Check Failed", `${shortname}\n${result.error}`);
    return;
  }

  const pos = result.positives || 0;
  const tot = result.total     || 0;

  logFile({ filename: shortname, url: download.url, positives: pos,
            total: tot, checkedAt: new Date().toISOString(),
            vtLink: result.permalink || "" });

  if (pos === 0 && tot > 0) {
    const { notifyClean } = await chrome.storage.sync.get("notifyClean");
    if (notifyClean)
      notify("✅ File Appears Clean",
        `${shortname}\n0 / ${tot} engines detected a threat.`);

  } else if (pos >= 5) {
    notify("🚨 MALICIOUS FILE DETECTED",
      `${shortname}\n${pos}/${tot} antivirus engines flagged this file.\n` +
      "Do NOT open. Use PE Threat Analyser for full analysis.");
    if (autoBlock) {
      try {
        await chrome.downloads.removeFile(delta.id);
        await chrome.downloads.erase({ id: delta.id });
        notify("🗑️ Download Blocked & Removed",
          `${shortname} was removed from your downloads folder.`);
      } catch (e) { console.error("Could not remove file:", e); }
    }

  } else if (pos > 0) {
    notify("⚠️ Suspicious — Low Detection",
      `${shortname}\n${pos}/${tot} engines flagged this file.\n` +
      "Scan with PE Threat Analyser before opening.");

  } else {
    notify("❓ File Not in VirusTotal Database",
      `${shortname}\nUse PE Threat Analyser for local static analysis.`);
  }
});

async function queryVT(url, apiKey) {
  try {
    const params   = new URLSearchParams({ apikey: apiKey, resource: url });
    const response = await fetch(`${VT_URL}?${params}`);
    if (response.status === 204)
      return { error: "Rate limit reached — wait 1 minute (free key)." };
    if (response.status === 403)
      return { error: "Invalid API key." };
    if (!response.ok)
      return { error: `HTTP ${response.status}` };
    const data = await response.json();
    if (data.response_code === 1)
      return { positives: data.positives, total: data.total,
               scan_date: data.scan_date, permalink: data.permalink,
               scans: data.scans };
    if (data.response_code === 0)
      return { positives: 0, total: 0, notFound: true };
    return { error: `VT response_code: ${data.response_code}` };
  } catch (err) {
    return { error: `Network error: ${err.message}` };
  }
}

function notify(title, message) {
  chrome.notifications.create({
    type: "basic", iconUrl: "icons/icon48.png",
    title, message, priority: 2
  });
}

async function logFile(record) {
  const { checkedFiles } = await chrome.storage.sync.get("checkedFiles");
  const updated = [record, ...(checkedFiles || [])].slice(0, 50);
  chrome.storage.sync.set({ checkedFiles: updated });
}
