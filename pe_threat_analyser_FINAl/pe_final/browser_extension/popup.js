document.addEventListener("DOMContentLoaded", async () => {
  const keyInput = document.getElementById("key");
  const saveBtn  = document.getElementById("savebtn");
  const msgEl    = document.getElementById("msg");
  const abToggle = document.getElementById("ab");
  const ncToggle = document.getElementById("nc");
  const sdot     = document.getElementById("sdot");
  const stxt     = document.getElementById("stxt");
  const list     = document.getElementById("list");

  const stored = await chrome.storage.sync.get(
    ["vtApiKey","autoBlock","notifyClean","checkedFiles"]
  );

  if (stored.vtApiKey) {
    keyInput.value = stored.vtApiKey;
    sdot.className = "dot";
    stxt.textContent = "API key configured — monitoring downloads";
  } else {
    sdot.className = "dot off";
    stxt.textContent = "No API key — set one below to enable checking";
  }

  abToggle.checked = stored.autoBlock  !== false;
  ncToggle.checked = stored.notifyClean === true;
  renderList(stored.checkedFiles || []);

  saveBtn.addEventListener("click", async () => {
    const key = keyInput.value.trim();
    if (!key) { showMsg("Please enter an API key.", false); return; }
    await chrome.storage.sync.set({ vtApiKey: key });
    showMsg("✓ API key saved.", true);
    sdot.className = "dot";
    stxt.textContent = "API key configured — monitoring downloads";
  });

  abToggle.addEventListener("change", () =>
    chrome.storage.sync.set({ autoBlock: abToggle.checked }));
  ncToggle.addEventListener("change", () =>
    chrome.storage.sync.set({ notifyClean: ncToggle.checked }));

  function showMsg(text, ok) {
    msgEl.textContent = text;
    msgEl.style.color = ok ? "#00E676" : "#FF5252";
    setTimeout(() => { msgEl.textContent = ""; }, 3000);
  }

  function renderList(files) {
    if (!files || files.length === 0) {
      list.innerHTML = '<div class="empty">No files checked yet.</div>';
      return;
    }
    list.innerHTML = "";
    files.slice(0,15).forEach(file => {
      const pos = file.positives || 0;
      const tot = file.total     || 0;
      let cls, res;
      if (tot === 0)   { cls="unk";    res="Not in VT database"; }
      else if (pos===0){ cls="clean";  res=`✓ Clean — 0/${tot} detections`; }
      else if (pos>=5) { cls="danger"; res=`⚠ MALICIOUS — ${pos}/${tot} detections`; }
      else             { cls="warn";   res=`⚠ Suspicious — ${pos}/${tot} detections`; }

      const div = document.createElement("div");
      div.className = `item ${cls}`;
      div.innerHTML = `
        <div class="iname" title="${file.filename}">${file.filename}</div>
        <div class="ires ${cls}">${res}</div>
        <div class="itime">${timeAgo(file.checkedAt)}</div>`;
      if (file.vtLink) {
        div.style.cursor = "pointer";
        div.addEventListener("click",
          () => chrome.tabs.create({ url: file.vtLink }));
      }
      list.appendChild(div);
    });
  }

  function timeAgo(iso) {
    if (!iso) return "";
    const diff = (Date.now() - new Date(iso)) / 60000;
    if (diff < 1)  return "Just now";
    if (diff < 60) return `${Math.floor(diff)}m ago`;
    if (diff < 1440) return `${Math.floor(diff/60)}h ago`;
    return new Date(iso).toLocaleDateString();
  }
});
