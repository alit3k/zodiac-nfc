/* Zodiac NFC — Friendly Flipper-Style Frontend */

const state = {
  connected: false,
  wallet: [],
  lastRead: null,
  copySource: null,
  targetInfo: null,
  smartTagKind: "wifi",
  editingCard: null,
  selectedColor: "blue",
  detailCard: null,
};

const $ = (id) => document.getElementById(id);

function toast(msg, type = "info") {
  const el = document.createElement("div");
  el.className = `toast ${type}`;
  el.textContent = msg;
  $("toasts").appendChild(el);
  setTimeout(() => el.remove(), 4200);
}

function beep(ok = true) {
  try {
    const ctx = new (window.AudioContext || window.webkitAudioContext)();
    const osc = ctx.createOscillator();
    const gain = ctx.createGain();
    osc.type = "sine";
    osc.frequency.value = ok ? 1320 : 440;
    gain.gain.value = 0.07;
    osc.connect(gain);
    gain.connect(ctx.destination);
    osc.start();
    osc.stop(ctx.currentTime + (ok ? 0.09 : 0.16));
  } catch {}
}

async function api(url, opts = {}) {
  const res = await fetch(url, {
    headers: { "Content-Type": "application/json" },
    ...opts,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `Error ${res.status}`);
  return data;
}

// ============================================================
// Theme Toggle & Top Navigation
// ============================================================
function applyTheme(theme) {
  document.documentElement.setAttribute("data-theme", theme);
  localStorage.setItem("zodiac_theme", theme);
  $("themeToggleBtn").textContent = theme === "dark" ? "\u2600" : "\u263E";
}
applyTheme(localStorage.getItem("zodiac_theme") || "dark");
$("themeToggleBtn").addEventListener("click", () => {
  const cur = document.documentElement.getAttribute("data-theme");
  applyTheme(cur === "dark" ? "light" : "dark");
});

function switchView(name) {
  document.querySelectorAll(".nav-pill").forEach((b) => b.classList.toggle("active", b.dataset.view === name));
  document.querySelectorAll(".view").forEach((v) => v.classList.toggle("active", v.id === `view-${name}`));
}
document.querySelectorAll(".nav-pill").forEach((btn) => {
  btn.addEventListener("click", () => switchView(btn.dataset.view));
});

// ============================================================
// Reader Connection Pill & Popover
// ============================================================
async function refreshPorts() {
  try {
    const { ports } = await api("/api/ports");
    const sel = $("portSelect");
    sel.innerHTML = ports.length
      ? ports.map((p) => `<option value="${p.device}">${p.device}${p.is_pl2303 ? " (Zodiac Reader)" : ""}</option>`).join("")
      : '<option value="">No USB reader found</option>';
  } catch {}
}

async function refreshStatus() {
  try {
    const st = await api("/api/status");
    state.connected = st.connected;
    $("readerDot").classList.toggle("ok", st.connected);
    $("readerStatusText").textContent = st.connected ? `Reader Ready · ${st.port}` : "Reader Not Connected";
    $("popDetail").textContent = st.connected && st.firmware
      ? `Zodiac v${st.firmware.version} (${st.firmware.ic}) connected on ${st.port}`
      : "Plug in your Zodiac USB reader and click Connect.";

    if (st.driver) {
      $("popDriverStatus").textContent = st.driver.message;
      const showBanner = !!st.driver.needs_fix && !st.connected;
      $("driverBanner").classList.toggle("hidden", !showBanner);
      if (showBanner) $("driverBannerMsg").textContent = st.driver.message;
    }
  } catch {}
}

async function runDriverInstall() {
  const b1 = $("installDriverBtn");
  const b2 = $("bannerInstallDriverBtn");
  b1.disabled = true;
  b2.disabled = true;
  $("popHealthOut").classList.remove("hidden");
  $("popHealthOut").textContent = "Approve the Windows permission prompt (UAC) to install the built-in USB driver...";
  toast("Please click 'Yes' on the Windows permission prompt to install the USB driver.");

  try {
    const res = await api("/api/driver/install", { method: "POST" });
    $("popHealthOut").textContent = res.detail || "Driver installed!";
    toast(res.reconnected ? `Driver installed & connected on ${res.port}!` : res.detail, res.ok ? "ok" : "err");
    await refreshPorts();
    await refreshStatus();
  } catch (e) {
    $("popHealthOut").textContent = e.message;
    toast(e.message, "err");
  } finally {
    b1.disabled = false;
    b2.disabled = false;
  }
}

$("installDriverBtn").addEventListener("click", runDriverInstall);
$("bannerInstallDriverBtn").addEventListener("click", runDriverInstall);

$("readerPillBtn").addEventListener("click", (e) => {
  e.stopPropagation();
  $("readerPopover").classList.toggle("hidden");
  refreshPorts();
});
document.addEventListener("click", (e) => {
  if (!$("readerPopover").contains(e.target) && e.target !== $("readerPillBtn")) {
    $("readerPopover").classList.add("hidden");
  }
});

$("reconnectBtn").addEventListener("click", async () => {
  try {
    const port = $("portSelect").value;
    await api("/api/connect", { method: "POST", body: JSON.stringify({ port }) });
    toast("Zodiac reader connected!", "ok");
    await refreshStatus();
  } catch (e) {
    toast(e.message, "err");
  }
});

$("healthCheckBtn").addEventListener("click", async () => {
  try {
    $("popHealthOut").classList.remove("hidden");
    $("popHealthOut").textContent = "Testing reader hardware...";
    const res = await api("/api/health", { method: "POST" });
    $("popHealthOut").textContent = res.ok
      ? "All 4 hardware checks passed (Link, ROM, RAM, Antenna OK)."
      : "One or more checks reported an issue — check USB cable.";
    toast(res.ok ? "Reader is healthy!" : "Reader test had a warning", res.ok ? "ok" : "err");
  } catch (e) {
    $("popHealthOut").textContent = e.message;
  }
});

// ============================================================
// Progress Poller (used during Auto-Read, Copy & Smart Tag Write)
// ============================================================
let progressTimer = null;
function startProgressPoll(barId, labelId) {
  stopProgressPoll();
  progressTimer = setInterval(async () => {
    try {
      const p = await api("/api/progress");
      if (p.active) {
        $(barId).style.width = `${p.percent}%`;
        $(labelId).textContent = p.message;
      }
    } catch {}
  }, 220);
}
function stopProgressPoll() {
  if (progressTimer) clearInterval(progressTimer);
  progressTimer = null;
}

// ============================================================
// VIEW 1: ONE-CLICK AUTO READ CARD
// ============================================================
function showReadResult(card) {
  state.lastRead = card;
  $("readIdleCard").classList.add("hidden");
  $("readResultView").classList.remove("hidden");

  const color = card.suggested_color || "blue";
  $("readVisualCard").className = `visual-card theme-${color}`;
  $("rvCategory").textContent = card.suggested_category || "NFC Card";
  $("rvTitle").textContent = card.saved_match ? card.saved_match.label : card.card_type;
  $("rvUid").textContent = card.uid_formatted || card.uid;
  $("rvProto").textContent = card.protocol || "13.56 MHz";
  $("rvSavedTag").classList.toggle("hidden", !card.saved_match);
  $("rvSummary").textContent = card.summary || "";

  const hl = $("rvHighlights");
  hl.innerHTML = (card.highlights || [])
    .map((h) => `<div class="hl-box"><div class="hl-k">${h.k}</div><div class="hl-v">${String(h.v).replace(/</g, "&lt;")}</div></div>`)
    .join("");

  $("rvCopyBtn").classList.toggle("hidden", !card.can_copy);
}

$("readCardBtn").addEventListener("click", async () => {
  $("readCardBtn").disabled = true;
  $("readTapCircle").classList.add("scanning");
  $("readProgressArea").classList.remove("hidden");
  $("readProgressBar").style.width = "10%";
  $("readProgressLabel").textContent = "Hold any card flat on the reader...";
  startProgressPoll("readProgressBar", "readProgressLabel");

  try {
    const res = await api("/api/smart/read", {
      method: "POST",
      body: JSON.stringify({ wait_seconds: 6.5 }),
    });
    if (res.found) {
      beep(true);
      showReadResult(res);
      toast(`Read ${res.card_type}!`, "ok");
    } else {
      beep(false);
      toast(res.message || "No card found — try holding it flat on the reader", "err");
    }
  } catch (e) {
    beep(false);
    toast(e.message, "err");
  } finally {
    stopProgressPoll();
    $("readCardBtn").disabled = false;
    $("readTapCircle").classList.remove("scanning");
    $("readProgressArea").classList.add("hidden");
  }
});

$("readAgainBtn").addEventListener("click", () => {
  $("readResultView").classList.add("hidden");
  $("readIdleCard").classList.remove("hidden");
});

$("rvSaveBtn").addEventListener("click", () => {
  if (!state.lastRead) return;
  openSaveModal({
    ...state.lastRead,
    label: state.lastRead.saved_match?.label || state.lastRead.card_type,
    category: state.lastRead.suggested_category || "Access Key",
    color: state.lastRead.suggested_color || "blue",
  });
});

$("rvCopyBtn").addEventListener("click", () => {
  if (!state.lastRead) return;
  beginCopyWithSource(state.lastRead);
});

$("rvExportNfcBtn").addEventListener("click", () => {
  if (state.lastRead) downloadFlipperNfc(state.lastRead);
});

// ============================================================
// VIEW 2: GUIDED 3-STEP COPY WIZARD
// ============================================================
function setCopyStep(step) {
  [1, 2, 3].forEach((n) => {
    $(`copyStep${n}`).classList.toggle("hidden", n !== step);
    const ind = $(`stepInd${n}`);
    ind.classList.toggle("active", n === step);
    ind.classList.toggle("done", n < step);
  });
}

function beginCopyWithSource(card) {
  state.copySource = card;
  state.targetInfo = null;
  switchView("copy");
  setCopyStep(2);
  $("copySourceBanner").innerHTML = `
    <div><b>Original Card:</b> ${(card.label || card.card_type).replace(/</g, "&lt;")} <span style="opacity:0.7">(${card.uid_formatted || card.uid})</span></div>
    <span class="vc-badge" style="background:rgba(59,130,246,0.2);color:var(--primary)">${card.card_type}</span>
  `;
  $("copyOptionsBox").classList.add("hidden");
  const tb = $("targetCheckBox").parentElement;
  tb.className = "target-box";
  $("targetCheckBox").innerHTML = `
    <div class="target-headline">Remove the original card and place your blank card on the reader.</div>
    <div class="target-detail">Click "Check Blank Card" to verify compatibility before copying.</div>
  `;
}

$("copyReadOriginalBtn").addEventListener("click", async () => {
  toast("Hold your original card flat on the reader...");
  try {
    const res = await api("/api/smart/read", { method: "POST", body: JSON.stringify({ wait_seconds: 6.0 }) });
    if (!res.found) {
      toast(res.message, "err");
      return;
    }
    if (!res.can_copy) {
      toast("This card type cannot be copied onto a standard blank card.", "err");
      return;
    }
    beep(true);
    beginCopyWithSource(res);
  } catch (e) {
    toast(e.message, "err");
  }
});

$("copyBack1Btn").addEventListener("click", () => setCopyStep(1));

$("checkBlankBtn").addEventListener("click", async () => {
  if (!state.copySource) return;
  try {
    const res = await api("/api/smart/check-target", {
      method: "POST",
      body: JSON.stringify({ source_family: state.copySource.family }),
    });
    const tb = $("targetCheckBox").parentElement;
    if (!res.found) {
      tb.className = "target-box";
      toast(res.message, "err");
      return;
    }
    state.targetInfo = res;
    tb.className = `target-box ${res.compatible ? "ok" : "bad"}`;
    $("targetCheckBox").innerHTML = `
      <div class="target-headline">${res.headline}</div>
      <div class="target-detail">${res.detail}</div>
    `;
    if (res.compatible) {
      beep(true);
      $("copyOptionsBox").classList.remove("hidden");
      const isMifare = res.copy_mode !== "ntag";
      $("optCopyKeysRow").classList.toggle("hidden", !isMifare);
      $("optCopyUidRow").classList.toggle("hidden", !isMifare);
      $("optCopyUid").checked = !!res.is_gen1a;
    } else {
      beep(false);
      $("copyOptionsBox").classList.add("hidden");
    }
  } catch (e) {
    toast(e.message, "err");
  }
});

$("startCopyBtn").addEventListener("click", async () => {
  if (!state.copySource || !state.targetInfo) return;
  setCopyStep(3);
  $("copyDoneIcon").textContent = "\u23F3";
  $("copyDoneIcon").className = "done-icon";
  $("copyDoneTitle").textContent = "Copying Card...";
  $("copyDoneMsg").textContent = "Keep your blank card steady on the reader until finished.";
  $("copyProgressArea").classList.remove("hidden");
  $("copyProgressBar").style.width = "10%";
  $("copyDoneActions").classList.add("hidden");
  startProgressPoll("copyProgressBar", "copyProgressLabel");

  try {
    const res = await api("/api/smart/copy", {
      method: "POST",
      body: JSON.stringify({
        source: state.copySource,
        copy_uid: $("optCopyUid").checked,
        copy_keys: $("optCopyKeys").checked,
        gen1a_mode: !!state.targetInfo.is_gen1a,
      }),
    });
    beep(true);
    $("copyProgressBar").style.width = "100%";
    $("copyDoneIcon").textContent = res.ok ? "\u2713" : "!";
    $("copyDoneIcon").className = res.ok ? "done-icon" : "done-icon warn";
    $("copyDoneTitle").textContent = res.ok ? "Copy Complete!" : "Partial Copy Finished";
    $("copyDoneMsg").textContent = res.summary;
    toast(res.summary, res.ok ? "ok" : "info");
  } catch (e) {
    beep(false);
    $("copyDoneIcon").textContent = "\u2715";
    $("copyDoneIcon").className = "done-icon warn";
    $("copyDoneTitle").textContent = "Copy Could Not Complete";
    $("copyDoneMsg").textContent = e.message;
    toast(e.message, "err");
  } finally {
    stopProgressPoll();
    $("copyProgressArea").classList.add("hidden");
    $("copyDoneActions").classList.remove("hidden");
  }
});

$("copyAnotherBlankBtn").addEventListener("click", () => {
  if (state.copySource) beginCopyWithSource(state.copySource);
});
$("copyFinishBtn").addEventListener("click", () => setCopyStep(1));

// ============================================================
// VIEW 3: MY CARDS WALLET + FLIPPER .NFC IMPORT / EXPORT
// ============================================================
async function loadWallet() {
  try {
    const { items } = await api("/api/vault");
    state.wallet = items || [];
    $("walletCount").textContent = String(state.wallet.length);
    renderWallet();
    renderCopySavedList();
  } catch {}
}

function renderWallet() {
  const q = ($("walletSearch").value || "").toLowerCase();
  const list = state.wallet.filter(
    (c) =>
      (c.label || "").toLowerCase().includes(q) ||
      (c.uid || "").toLowerCase().includes(q) ||
      (c.category || "").toLowerCase().includes(q) ||
      (c.card_type || "").toLowerCase().includes(q)
  );
  const grid = $("walletGrid");
  if (!list.length) {
    grid.innerHTML = `
      <div class="empty-wallet">
        <div class="empty-ico">&#x2605;</div>
        <h3>${state.wallet.length ? "No matching cards" : "Your Wallet is Empty"}</h3>
        <p>Read a card or import a Flipper Zero <code>.nfc</code> file to see your cards here.</p>
      </div>`;
    return;
  }
  grid.innerHTML = "";
  list.forEach((c) => {
    const card = document.createElement("div");
    card.className = `visual-card theme-${c.color || "blue"}`;
    card.innerHTML = `
      <div class="vc-top"><span class="vc-badge">${(c.category || "Card").replace(/</g, "&lt;")}</span><span class="vc-chip"></span></div>
      <div class="vc-title">${(c.label || "My Card").replace(/</g, "&lt;")}</div>
      <div class="vc-uid">${c.uid_formatted || c.uid}</div>
      <div class="vc-foot"><span>${c.card_type || "NFC"}</span><span>${c.can_copy ? "Copyable" : "ID Only"}</span></div>
    `;
    card.addEventListener("click", () => openDetailModal(c));
    grid.appendChild(card);
  });
}

function renderCopySavedList() {
  const copyable = state.wallet.filter((c) => c.can_copy || c.dump || c.ntag_dump);
  const box = $("copySavedList");
  if (!copyable.length) {
    box.innerHTML = '<div class="empty-msg">No copyable saved cards yet. Tap an original card above or save one from Read Card.</div>';
    return;
  }
  box.innerHTML = "";
  copyable.forEach((c) => {
    const el = document.createElement("div");
    el.className = `mini-card theme-${c.color || "blue"}`;
    el.innerHTML = `
      <div style="font-weight:700">${(c.label || "Card").replace(/</g, "&lt;")}</div>
      <div style="font-size:12px;opacity:0.9">${c.card_type}</div>
      <div style="font-size:11px;font-family:var(--mono);opacity:0.85">${c.uid_formatted || c.uid}</div>
    `;
    el.addEventListener("click", () => beginCopyWithSource(c));
    box.appendChild(el);
  });
}

$("walletSearch").addEventListener("input", renderWallet);

async function handleImportFile(file, jumpToCopy = false) {
  if (!file) return;
  try {
    const isNfc = file.name.toLowerCase().endsWith(".nfc");
    let body;
    if (isNfc) {
      body = { filename: file.name, kind: "nfc", content: await file.text() };
    } else {
      const bytes = new Uint8Array(await file.arrayBuffer());
      let bin = "";
      bytes.forEach((b) => (bin += String.fromCharCode(b)));
      body = { filename: file.name, kind: "mfd", content_b64: btoa(bin) };
    }
    const { item } = await api("/api/flipper/import", {
      method: "POST",
      body: JSON.stringify(body),
    });
    toast(`Imported "${item.label}" into My Cards!`, "ok");
    await loadWallet();
    if (jumpToCopy && item.can_copy) beginCopyWithSource(item);
  } catch (e) {
    toast(e.message, "err");
  }
}

$("walletImportFile").addEventListener("change", (e) => {
  handleImportFile(e.target.files?.[0], false);
  e.target.value = "";
});
$("copyImportFile").addEventListener("change", (e) => {
  handleImportFile(e.target.files?.[0], true);
  e.target.value = "";
});

async function downloadFlipperNfc(card) {
  const res = await fetch("/api/flipper/export", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ card }),
  });
  const blob = await res.blob();
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = `${(card.label || card.uid || "card").replace(/[^a-zA-Z0-9_-]/g, "_")}.nfc`;
  a.click();
  toast("Exported Flipper Zero .nfc file!", "ok");
}

async function downloadMfd(card) {
  const res = await fetch("/api/flipper/export-mfd", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ card }),
  });
  const blob = await res.blob();
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = `${(card.label || card.uid || "card").replace(/[^a-zA-Z0-9_-]/g, "_")}.mfd`;
  a.click();
  toast("Exported .mfd backup!", "ok");
}

// Save / Edit Modal
function openSaveModal(cardObj, isEdit = false) {
  state.editingCard = cardObj;
  $("saveModalTitle").textContent = isEdit ? "Edit Card" : "Save to My Cards";
  $("smLabel").value = cardObj.label || "";
  $("smCategory").value = cardObj.category || "Access Key";
  $("smNotes").value = cardObj.notes || "";
  setSelectedColor(cardObj.color || "blue");
  $("saveModal").classList.remove("hidden");
  $("smLabel").focus();
}

function setSelectedColor(color) {
  state.selectedColor = color;
  document.querySelectorAll("#smColors .swatch").forEach((s) => s.classList.toggle("active", s.dataset.color === color));
}
document.querySelectorAll("#smColors .swatch").forEach((s) => {
  s.addEventListener("click", () => setSelectedColor(s.dataset.color));
});
["closeSaveModal", "cancelSaveModal"].forEach((id) =>
  $(id).addEventListener("click", () => $("saveModal").classList.add("hidden"))
);

$("confirmSaveBtn").addEventListener("click", async () => {
  if (!state.editingCard) return;
  try {
    await api("/api/vault", {
      method: "POST",
      body: JSON.stringify({
        ...state.editingCard,
        label: $("smLabel").value,
        category: $("smCategory").value,
        color: state.selectedColor,
        notes: $("smNotes").value,
      }),
    });
    $("saveModal").classList.add("hidden");
    toast("Card saved to My Cards!", "ok");
    await loadWallet();
  } catch (e) {
    toast(e.message, "err");
  }
});

// Detail Modal
function openDetailModal(c) {
  state.detailCard = c;
  $("dmHeading").textContent = c.label || "Card Details";
  $("dmVisualCard").className = `visual-card theme-${c.color || "blue"}`;
  $("dmCategory").textContent = c.category || "Card";
  $("dmLabel").textContent = c.label || "My Card";
  $("dmUid").textContent = c.uid_formatted || c.uid;
  $("dmType").textContent = c.card_type || "NFC";
  $("dmDate").textContent = c.saved_at || "";
  $("dmSummary").textContent = c.summary || "";
  $("dmNotes").textContent = c.notes ? `Notes: ${c.notes}` : "";
  $("dmNotes").classList.toggle("hidden", !c.notes);
  $("dmCopyBtn").classList.toggle("hidden", !(c.can_copy || c.dump || c.ntag_dump));
  $("dmExportMfdBtn").classList.toggle("hidden", !c.dump);
  $("detailModal").classList.remove("hidden");
}

$("closeDetailModal").addEventListener("click", () => $("detailModal").classList.add("hidden"));
$("dmCopyBtn").addEventListener("click", () => {
  $("detailModal").classList.add("hidden");
  if (state.detailCard) beginCopyWithSource(state.detailCard);
});
$("dmExportNfcBtn").addEventListener("click", () => {
  if (state.detailCard) downloadFlipperNfc(state.detailCard);
});
$("dmExportMfdBtn").addEventListener("click", () => {
  if (state.detailCard) downloadMfd(state.detailCard);
});
$("dmEditBtn").addEventListener("click", () => {
  $("detailModal").classList.add("hidden");
  if (state.detailCard) openSaveModal(state.detailCard, true);
});
$("dmDeleteBtn").addEventListener("click", async () => {
  if (!state.detailCard) return;
  await api(`/api/vault/${state.detailCard.id}`, { method: "DELETE" });
  $("detailModal").classList.add("hidden");
  toast(`Deleted "${state.detailCard.label}"`);
  await loadWallet();
});

// ============================================================
// VIEW 4: EASY SMART TAG MAKER + LIVE PHONE PREVIEW
// ============================================================
function updatePhonePreview() {
  const k = state.smartTagKind;
  if (k === "wifi") {
    const ssid = $("stWifiSsid").value.trim() || "Guest_WiFi";
    $("previewTitle").textContent = "Wi-Fi NFC Tag";
    $("previewBody").textContent = `Tap to join "${ssid}" automatically`;
  } else if (k === "uri") {
    const u = $("stUri").value.trim() || "https://example.com";
    $("previewTitle").textContent = "Website NFC Tag";
    $("previewBody").textContent = `Open ${u}`;
  } else if (k === "vcard") {
    const name = $("stVcName").value.trim() || "Alex Rivera";
    const org = $("stVcOrg").value.trim();
    $("previewTitle").textContent = "Contact Card";
    $("previewBody").textContent = org ? `Add ${name} (${org}) to Contacts` : `Add ${name} to Contacts`;
  } else {
    const t = $("stText").value.trim() || "Hello from Zodiac NFC!";
    $("previewTitle").textContent = "Text Note";
    $("previewBody").textContent = t.slice(0, 70);
  }
}

document.querySelectorAll("#tagTypeTiles .tag-tile").forEach((tile) => {
  tile.addEventListener("click", () => {
    document.querySelectorAll("#tagTypeTiles .tag-tile").forEach((t) => t.classList.remove("active"));
    document.querySelectorAll(".tag-form").forEach((f) => f.classList.add("hidden"));
    tile.classList.add("active");
    state.smartTagKind = tile.dataset.kind;
    $(`tf-${state.smartTagKind}`).classList.remove("hidden");
    updatePhonePreview();
  });
});

["stWifiSsid", "stUri", "stVcName", "stVcOrg", "stText"].forEach((id) => {
  $(id)?.addEventListener("input", updatePhonePreview);
});

$("writeSmartTagBtn").addEventListener("click", async () => {
  const k = state.smartTagKind;
  const payload = { kind: k };
  if (k === "wifi") {
    payload.ssid = $("stWifiSsid").value;
    payload.password = $("stWifiPass").value;
    payload.auth = $("stWifiAuth").value;
  } else if (k === "uri") {
    payload.uri = $("stUri").value;
  } else if (k === "vcard") {
    payload.name = $("stVcName").value;
    payload.org = $("stVcOrg").value;
    payload.phone = $("stVcPhone").value;
    payload.email = $("stVcEmail").value;
  } else {
    payload.text = $("stText").value;
  }

  $("writeSmartTagBtn").disabled = true;
  $("tagProgressArea").classList.remove("hidden");
  $("tagProgressBar").style.width = "20%";
  $("tagProgressLabel").textContent = "Hold a blank NFC tag flat on the reader...";
  startProgressPoll("tagProgressBar", "tagProgressLabel");

  try {
    const { result } = await api("/api/smart/write-tag", {
      method: "POST",
      body: JSON.stringify(payload),
    });
    beep(true);
    toast(`Smart Tag ready! Written to ${result.card_type} (${result.bytes_written} bytes). Tap with your phone to test!`, "ok");
  } catch (e) {
    beep(false);
    toast(e.message, "err");
  } finally {
    stopProgressPoll();
    $("writeSmartTagBtn").disabled = false;
    $("tagProgressArea").classList.add("hidden");
  }
});

// Init
(async function init() {
  await refreshStatus();
  await loadWallet();
  updatePhonePreview();
  setInterval(refreshStatus, 5000);
})();
