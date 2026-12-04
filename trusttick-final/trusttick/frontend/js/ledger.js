/*
 * TrustTick — Ledger (received payments) CSV upload
 * Sends the file to POST /ledger/upload and shows the backend's own
 * success or error message. The header check below only warns; the
 * backend has the final say on whether the format is valid.
 */
(function () {
  const csvInput = $("#csvInput");
  const dropzone = $("#csvDropzone");
  const selectedBox = $("#csvSelected");
  const nameEl = $("#csvName");
  const metaEl = $("#csvMeta");
  const headerCheck = $("#headerCheck");
  const previewEl = $("#csvPreview");
  const changeBtn = $("#csvChangeBtn");
  const removeBtn = $("#csvRemoveBtn");
  const uploadBtn = $("#uploadBtn");
  const uploadBtnText = $("#uploadBtnText");
  const messageBox = $("#ledgerMessage");

  const PREVIEW_ROWS = 5;
  let selectedFile = null;
  let busy = false;

  $("#maxCsvMb").textContent = CONFIG.MAX_CSV_MB;

  // Ledger mode: append (safe default) or replace (wipes the existing ledger)
  const defaultMode = CONFIG.DEFAULT_LEDGER_MODE === "replace" ? "replace" : "append";
  $all('input[name="ledgerMode"]').forEach(function (r) { r.checked = r.value === defaultMode; });
  function selectedMode() {
    const checked = $('input[name="ledgerMode"]:checked');
    return checked ? checked.value : defaultMode;
  }
  $("#formatBox").textContent = CONFIG.LEDGER_COLUMNS.join(",");

  /* ---------- Template download ---------- */
  $("#templateBtn").addEventListener("click", function () {
    const blob = new Blob([CONFIG.LEDGER_COLUMNS.join(",") + "\n"], { type: "text/csv" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "trusttick-ledger-template.csv";
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
  });

  /* ---------- Minimal CSV parsing (for the preview only) ---------- */
  function parseCsvLine(line) {
    const out = [];
    let cur = "";
    let quoted = false;
    for (let i = 0; i < line.length; i++) {
      const ch = line[i];
      if (quoted) {
        if (ch === '"' && line[i + 1] === '"') { cur += '"'; i++; }
        else if (ch === '"') quoted = false;
        else cur += ch;
      } else if (ch === '"') quoted = true;
      else if (ch === ",") { out.push(cur); cur = ""; }
      else cur += ch;
    }
    out.push(cur);
    return out.map(function (c) { return c.trim(); });
  }

  function readText(file) {
    return new Promise(function (resolve, reject) {
      const reader = new FileReader();
      reader.onload = function () { resolve(String(reader.result || "")); };
      reader.onerror = function () { reject(reader.error); };
      reader.readAsText(file);
    });
  }

  function renderPreview(header, rows, totalRows) {
    if (!header.length) { previewEl.innerHTML = ""; return; }
    const head = "<tr>" + header.map(function (h) { return "<th>" + escapeHtml(h) + "</th>"; }).join("") + "</tr>";
    const body = rows.map(function (r) {
      return "<tr>" + header.map(function (_, i) { return "<td>" + escapeHtml(r[i] != null ? r[i] : "") + "</td>"; }).join("") + "</tr>";
    }).join("");
    previewEl.innerHTML =
      '<p class="muted small" style="margin:12px 0 8px">Preview (first ' + Math.min(PREVIEW_ROWS, totalRows) + " of " + totalRows + " rows)</p>" +
      '<div class="table-wrap"><table><thead>' + head + "</thead><tbody>" + body + "</tbody></table></div>";
  }

  function checkHeader(header) {
    const expected = CONFIG.LEDGER_COLUMNS.map(function (c) { return c.toLowerCase(); });
    const got = header.map(function (c) { return c.toLowerCase().replace(/^﻿/, ""); });
    const missing = expected.filter(function (c) { return got.indexOf(c) === -1; });
    if (!missing.length) {
      showMessage(headerCheck, "success", "Column headers look correct.");
    } else {
      showMessage(headerCheck, "warning",
        "Missing column(s): " + missing.join(", ") + ". The upload may be rejected — check the required format above.");
    }
  }

  /* ---------- File selection ---------- */
  async function setFile(file) {
    clearMessage(messageBox);
    if (fileExtension(file.name) !== "csv") {
      showMessage(messageBox, "error", "Please choose a .csv file.");
      csvInput.value = "";
      return;
    }
    if (file.size === 0) {
      showMessage(messageBox, "error", "This file is empty.");
      csvInput.value = "";
      return;
    }
    if (file.size > CONFIG.MAX_CSV_MB * 1024 * 1024) {
      showMessage(messageBox, "error", "This file is too large (" + formatBytes(file.size) + "). Maximum is " + CONFIG.MAX_CSV_MB + " MB.");
      csvInput.value = "";
      return;
    }

    selectedFile = file;
    nameEl.textContent = file.name;
    metaEl.textContent = formatBytes(file.size);
    dropzone.classList.add("hidden");
    selectedBox.classList.remove("hidden");
    uploadBtn.disabled = false;

    try {
      const text = await readText(file);
      const lines = text.split(/\r?\n/).filter(function (l) { return l.trim() !== ""; });
      const header = lines.length ? parseCsvLine(lines[0]) : [];
      const dataLines = lines.slice(1);
      metaEl.textContent = formatBytes(file.size) + " · " + dataLines.length + " payment rows";
      checkHeader(header);
      renderPreview(header, dataLines.slice(0, PREVIEW_ROWS).map(parseCsvLine), dataLines.length);
      if (!dataLines.length) {
        showMessage(messageBox, "warning", "This file has headers but no payment rows.");
      }
    } catch (e) {
      clearMessage(headerCheck);
      previewEl.innerHTML = "";
    }
  }

  function removeFile() {
    if (busy) return;
    selectedFile = null;
    csvInput.value = "";
    selectedBox.classList.add("hidden");
    dropzone.classList.remove("hidden");
    clearMessage(headerCheck);
    previewEl.innerHTML = "";
    uploadBtn.disabled = true;
  }

  function openPicker() { if (!busy) csvInput.click(); }

  csvInput.addEventListener("change", function () {
    if (csvInput.files && csvInput.files[0]) setFile(csvInput.files[0]);
  });
  dropzone.addEventListener("click", openPicker);
  dropzone.addEventListener("keydown", function (e) {
    if (e.key === "Enter" || e.key === " ") { e.preventDefault(); openPicker(); }
  });
  ["dragenter", "dragover"].forEach(function (evt) {
    dropzone.addEventListener(evt, function (e) { e.preventDefault(); dropzone.classList.add("dragover"); });
  });
  ["dragleave", "drop"].forEach(function (evt) {
    dropzone.addEventListener(evt, function (e) { e.preventDefault(); dropzone.classList.remove("dragover"); });
  });
  dropzone.addEventListener("drop", function (e) {
    const file = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0];
    if (file) setFile(file);
  });
  changeBtn.addEventListener("click", function () { clearMessage(messageBox); openPicker(); });
  removeBtn.addEventListener("click", function () { clearMessage(messageBox); removeFile(); });

  /* ---------- Upload ---------- */
  function setBusy(state) {
    busy = state;
    uploadBtn.disabled = state || !selectedFile;
    changeBtn.disabled = state;
    removeBtn.disabled = state;
    uploadBtnText.textContent = state ? "Uploading…" : "Upload Ledger";
    const existing = uploadBtn.querySelector(".spinner");
    if (state && !existing) uploadBtn.insertAdjacentHTML("afterbegin", '<span class="spinner" aria-hidden="true"></span>');
    if (!state && existing) existing.remove();
  }

  function plural(n, word) { return n + " " + word + (Number(n) === 1 ? "" : "s"); }

  function successText(data, mode) {
    if (data && typeof data === "object") {
      const parts = [];
      if (data.uploaded_rows != null) {
        parts.push((mode === "replace" ? "Ledger replaced with " : "Added ") + plural(data.uploaded_rows, "payment") + ".");
      }
      if (data.ledger_count != null) {
        parts.push("Your ledger now has " + plural(data.ledger_count, "payment") + ".");
      }
      if (parts.length) return parts.join(" ");
      return data.message || data.detail || "Ledger uploaded successfully.";
    }
    if (typeof data === "string" && data.trim()) return data;
    return "Ledger uploaded successfully.";
  }

  uploadBtn.addEventListener("click", async function () {
    if (!selectedFile || busy) return;
    const mode = selectedMode();
    if (mode === "replace" &&
        !window.confirm("Replace your ledger?\n\nAll previously uploaded payments will be deleted and only this file will be kept.")) {
      return;
    }
    clearMessage(messageBox);
    setBusy(true);
    try {
      let data;
      if (CONFIG.USE_MOCK && window.MOCK) {
        data = await MOCK.uploadLedger(selectedFile, mode);
      } else {
        const form = new FormData();
        form.append(CONFIG.FIELDS.LEDGER_FILE, selectedFile, selectedFile.name);
        form.append(CONFIG.FIELDS.SHOP_ID, Session.shopId());
        form.append(CONFIG.FIELDS.LEDGER_MODE, mode);
        data = await apiPostForm(CONFIG.ENDPOINTS.LEDGER_UPLOAD, form);
      }
      showMessage(messageBox, "success", successText(data, mode));
    } catch (err) {
      showMessage(messageBox, "error", err.message || "Upload failed. Please try again.");
    } finally {
      setBusy(false);
    }
  });
})();
