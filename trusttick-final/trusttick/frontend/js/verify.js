/*
 * TrustTick — Payment Verification
 * Supports both Backend API and Development Mock Data.
 */

(function () {

  // ---------- Elements ----------

  const fileInput = $("#fileInput");
  const dropzone = $("#dropzone");
  const previewWrap = $("#previewWrap");
  const previewImg = $("#previewImg");
  const fileNameEl = $("#fileName");
  const fileSizeEl = $("#fileSize");
  const changeBtn = $("#changeBtn");
  const removeBtn = $("#removeBtn");
  const verifyBtn = $("#verifyBtn");
  const verifyBtnText = $("#verifyBtnText");
  const uploadMessage = $("#uploadMessage");

  const timelineCard = $("#timelineCard");
  const waitingBox = $("#waitingBox");
  const guardianAlert = $("#guardianAlert");
  const timelineEl = $("#timeline");

  const resultSection = $("#resultSection");
  const verdictBox = $("#verdictBox");
  const extractedCard = $("#extractedCard");
  const newCheckBtn = $("#newCheckBtn");

  $("#maxMb").textContent = CONFIG.MAX_IMAGE_MB;

  let selectedFile = null;
  let previewUrl = null;
  let busy = false;


  // ---------- File Validation ----------

  function validateFile(file) {

    const ext = fileExtension(file.name);

    const typeOk = CONFIG.ALLOWED_IMAGE_TYPES.includes(file.type);
    const extOk = CONFIG.ALLOWED_IMAGE_EXT.includes(ext);

    if (!typeOk || !extOk) {
      return "Only JPG, JPEG or PNG images are allowed.";
    }

    if (file.size === 0) {
      return "This file is empty.";
    }

    if (file.size > CONFIG.MAX_IMAGE_MB * 1024 * 1024) {
      return "Maximum image size is " + CONFIG.MAX_IMAGE_MB + " MB.";
    }

    return null;
  }


  // ---------- File Selection ----------

  function setFile(file) {

    clearMessage(uploadMessage);

    const error = validateFile(file);

    if (error) {
      showMessage(uploadMessage, "error", error);
      fileInput.value = "";
      return;
    }

    if (previewUrl) {
      URL.revokeObjectURL(previewUrl);
    }

    selectedFile = file;
    previewUrl = URL.createObjectURL(file);

    previewImg.src = previewUrl;

    fileNameEl.textContent = file.name;
    fileSizeEl.textContent = formatBytes(file.size);

    dropzone.classList.add("hidden");
    previewWrap.classList.remove("hidden");

    verifyBtn.disabled = false;

    resetResults();
  }


  function removeFile() {

    if (busy) return;

    if (previewUrl) {
      URL.revokeObjectURL(previewUrl);
    }

    previewUrl = null;
    selectedFile = null;

    fileInput.value = "";
    previewImg.removeAttribute("src");

    previewWrap.classList.add("hidden");
    dropzone.classList.remove("hidden");

    verifyBtn.disabled = true;

    clearMessage(uploadMessage);

    resetResults();
  }


  function openPicker() {

    if (!busy) {
      fileInput.click();
    }

  }


  fileInput.addEventListener("change", function () {

    if (fileInput.files && fileInput.files[0]) {
      setFile(fileInput.files[0]);
    }

  });


  dropzone.addEventListener("click", openPicker);


  dropzone.addEventListener("keydown", function (e) {

    if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      openPicker();
    }

  });


  ["dragenter", "dragover"].forEach(function (eventName) {

    dropzone.addEventListener(eventName, function (e) {

      e.preventDefault();
      dropzone.classList.add("dragover");

    });

  });


  ["dragleave", "drop"].forEach(function (eventName) {

    dropzone.addEventListener(eventName, function (e) {

      e.preventDefault();
      dropzone.classList.remove("dragover");

    });

  });


  dropzone.addEventListener("drop", function (e) {

    const file = e.dataTransfer.files[0];

    if (file) {
      setFile(file);
    }

  });


  changeBtn.addEventListener("click", openPicker);
  removeBtn.addEventListener("click", removeFile);


  newCheckBtn.addEventListener("click", function () {

    removeFile();

    window.scrollTo({
      top: 0,
      behavior: "smooth"
    });

  });


  // ---------- Helpers ----------

  function firstDefined() {

    for (let i = 0; i < arguments.length; i++) {

      if (
        arguments[i] !== undefined &&
        arguments[i] !== null &&
        arguments[i] !== ""
      ) {
        return arguments[i];
      }

    }

    return null;
  }


  function setText(id, value, className) {

    const element = $("#" + id);

    element.textContent =
      value === null || value === undefined || value === ""
        ? "Not available"
        : value;

    element.className =
      "match-value " + (className || "match-neutral");

  }


  // ---------- Timeline ----------

  const STATUS_MAP = {

    passed: ["passed", "pass", "ok", "success", "done", "completed"],

    blocked: ["blocked", "block", "rejected", "denied"],

    failed: ["failed", "fail", "error"],

    warning: ["warning", "warn", "suspicious"],

    skipped: ["skipped", "skip", "not_run"],

    pending: ["pending", "running", "processing"]

  };


  const STATUS_LABEL = {

    passed: "Passed",
    blocked: "Blocked",
    failed: "Failed",
    warning: "Warning",
    skipped: "Skipped",
    pending: "Pending",
    "not-reached": "Not reached"

  };


  const STATUS_ICON = {

    passed: "✓",
    blocked: "✕",
    failed: "!",
    warning: "!",
    skipped: "–",
    pending: "…",
    "not-reached": "–"

  };


  function normalizeStatus(raw) {

    const value = String(
      raw.status || raw.result || raw.state || ""
    ).toLowerCase().trim();

    for (const key in STATUS_MAP) {

      if (STATUS_MAP[key].includes(value)) {

        return {
          key: key,
          label: STATUS_LABEL[key]
        };

      }

    }

    return {
      key: "unknown",
      label: value || "No status"
    };

  }


  function stepLabel(id) {

    const key = String(id).trim().toLowerCase();

    if (CONFIG.STEP_LABELS[key]) {
      return CONFIG.STEP_LABELS[key];
    }

    return key.replace(/_/g, " ");

  }


  function normalizeStep(raw, index) {

    raw = raw || {};

    const id = String(
      raw.agent ||
      raw.name ||
      raw.step ||
      CONFIG.EXPECTED_STEPS[index] ||
      "Step " + (index + 1)
    );

    return {

      id: id,

      name: stepLabel(id),

      status: normalizeStatus(raw),

      info: raw.detail || raw.message || null,

      isGuardian: /^guardian/i.test(id)

    };

  }


  function renderInfo(info) {

    if (info == null) return "";

    if (typeof info === "object") {
      return escapeHtml(JSON.stringify(info));
    }

    return escapeHtml(info);

  }


  function stepHtml(step, order) {

    const key = step.status.key;
    const icon = STATUS_ICON[key] || "?";

    return (

      '<li class="tl-step ' + key + '">' +

        '<span class="tl-dot">' +
          icon +
        "</span>" +

        '<div class="tl-body">' +

          '<div class="tl-head">' +

            '<span class="tl-name">' +
              escapeHtml(step.name) +
            "</span>" +

            '<span class="tl-order">Step ' +
              order +
            "</span>" +

            '<span class="tl-status">' +
              escapeHtml(step.status.label) +
            "</span>" +

          "</div>" +

          (step.info != null
            ? '<div class="tl-info">' +
                renderInfo(step.info) +
              "</div>"
            : "") +

        "</div>" +

      "</li>"

    );

  }


  async function renderTimeline(steps, blocked) {

    timelineEl.innerHTML = "";

    const normalized = steps.map(normalizeStep);

    const rows = normalized.slice();

    if (blocked && rows.length < CONFIG.EXPECTED_STEPS.length) {

      CONFIG.EXPECTED_STEPS.slice(rows.length).forEach(function (id) {

        rows.push({

          id: id,

          name: stepLabel(id),

          status: {
            key: "not-reached",
            label: STATUS_LABEL["not-reached"]
          },

          info: null

        });

      });

    }


    const reduceMotion =
      window.matchMedia &&
      window.matchMedia("(prefers-reduced-motion: reduce)").matches;

    const delay = reduceMotion ? 0 : 350;


    return new Promise(function (resolve) {

      if (!rows.length) {

        timelineEl.innerHTML =
          '<li class="muted small">No verification steps returned.</li>';

        resolve(normalized);

        return;

      }


      rows.forEach(function (step, index) {

        setTimeout(function () {

          timelineEl.insertAdjacentHTML(
            "beforeend",
            stepHtml(step, index + 1)
          );

          if (index === rows.length - 1) {
            resolve(normalized);
          }

        }, delay * index);

      });

    });

  }


  // ---------- Guardian Alert ----------

  function renderGuardianAlert(reason) {

    guardianAlert.innerHTML =

      '<div class="guardian-alert" role="alert">' +

        '<span class="ga-icon" aria-hidden="true">!</span>' +

        "<div>" +

          "<h3>Guardian blocked this payment</h3>" +

          "<p>" +
            escapeHtml(reason) +
          "</p>" +

        "</div>" +

      "</div>";

  }


  // ---------- Verdict ----------

  function renderVerdict(data) {

    const verdict = String(data.verdict || "").toUpperCase();

    const cls =
      verdict === "REAL"
        ? "real"
        : verdict === "SUSPICIOUS"
          ? "suspicious"
          : verdict === "FAKE"
            ? "fake"
            : "unknown";


    const icon = {

      real: "✓",
      suspicious: "!",
      fake: "✕",
      unknown: "?"

    }[cls];


    const advice = {

      real: "The backend classified this payment as REAL.",

      suspicious: "This payment needs further checking.",

      fake: "The backend classified this payment as FAKE.",

      unknown: "Unknown verification result."

    }[cls];


    const reason = data.reason || "No explanation provided.";


    verdictBox.innerHTML =

      '<div class="verdict ' + cls + '" role="status">' +

        '<span class="v-icon">' +
          icon +
        "</span>" +

        "<div>" +

          '<div class="v-label">' +
            escapeHtml(verdict || "UNKNOWN") +
          "</div>" +

          '<div class="small">' +
            escapeHtml(advice) +
          "</div>" +

          "<ul><li>" +
            escapeHtml(reason) +
          "</li></ul>" +

        "</div>" +

      "</div>";

  }


  // ---------- Risk Score ----------

  function renderRisk(data) {

    const score = data.risk_score;

    const number = $("#riskNumber");
    const fill = $("#riskFill");


    if (
      typeof score !== "number" ||
      score < 0 ||
      score > 1
    ) {

      number.textContent = "Not available";
      fill.style.width = "0%";

      return;

    }


    const percentage = score * 100;

    number.textContent = percentage.toFixed(0) + "%";

    fill.style.width = percentage + "%";


    let level;

    if (score < 0.30) {
      level = "Low";
    } else if (score < 0.70) {
      level = "Moderate";
    } else {
      level = "High";
    }

    number.title = level + " risk";

  }


  // ---------- Transaction Matching ----------

  function renderMatching(data) {

    const match = data.match;

    const warningBox = $("#matchingWarnings");

    const warnings = [];


    if (!match) {

      setText("idMatch", "Not available");

      setText("duplicateMatch", "Not available");

      setText("amountMatch", "Not available");

      setText("timeDifference", "Not available");

      warningBox.innerHTML =
        '<div class="warning-item">' +
        'Matching information is not available.' +
        '</div>';

      return;

    }


    // Transaction ID

    if (match.id_found === true) {

      setText(
        "idMatch",
        "Found in ledger",
        "match-good"
      );

    } else {

      setText(
        "idMatch",
        "Not found in ledger",
        "match-bad"
      );

      warnings.push(
        "Transaction ID was not found in the shop ledger."
      );

    }


    // Duplicate Check

    if (match.is_duplicate === true) {

      setText(
        "duplicateMatch",
        "Duplicate detected",
        "match-bad"
      );

      warnings.push(
        "This transaction ID has already been used."
      );

    } else if (match.is_duplicate === false) {

      setText(
        "duplicateMatch",
        "No duplicate detected",
        "match-good"
      );

    } else {

      setText("duplicateMatch", "Not available");

    }


    // Amount Check

    if (match.amount_match === true) {

      setText(
        "amountMatch",
        "Amount matches",
        "match-good"
      );

    } else if (match.amount_match === false) {

      setText(
        "amountMatch",
        "Amount mismatch",
        "match-bad"
      );

      warnings.push(
        "Receipt amount does not match the ledger amount."
      );

    } else {

      setText(
        "amountMatch",
        "Could not compare",
        "match-neutral"
      );

    }


    // Time Difference

    if (typeof match.time_diff_seconds === "number") {

      const seconds = match.time_diff_seconds;

      setText(
        "timeDifference",
        seconds + " seconds",
        "match-neutral"
      );


      if (seconds > 600) {

        warnings.push(
          "Receipt time differs from the ledger by more than 10 minutes."
        );

      }

    } else {

      setText("timeDifference", "Not available");

    }


    // Warnings Display

    if (warnings.length) {

      warningBox.innerHTML = warnings.map(function (warning) {

        return (
          '<div class="warning-item">' +
            escapeHtml(warning) +
          "</div>"
        );

      }).join("");

    } else {

      warningBox.innerHTML =
        '<div class="success-item">' +
        'No matching issues were reported.' +
        '</div>';

    }

  }


  // ---------- Extracted Payment Details ----------

  function formatAmount(ex) {

    const amount = firstDefined(ex.amount);

    if (amount === null) return null;

    const number = Number(amount);

    if (!Number.isNaN(number)) {

      return "Rs. " + number.toLocaleString("en-PK", {
        maximumFractionDigits: 2
      });

    }

    return String(amount);

  }


  function renderExtracted(data, blocked) {

    const ex = data.extracted || {};

    const values = {

      amount: formatAmount(ex),

      txn: ex.txn_id,

      dateTime: ex.time,

      sender: ex.sender,

      app: ex.payment_app,

      confidence: ex.confidence

    };


    const anyValue = Object.values(values).some(function (value) {

      return value !== null &&
        value !== undefined &&
        value !== "";

    });


    extractedCard.classList.toggle(
      "hidden",
      blocked && !anyValue
    );


    function setValue(id, value) {

      const element = $("#" + id);

      if (value === null || value === undefined || value === "") {

        element.textContent = "Not found";
        element.classList.add("empty");

      } else {

        element.textContent = value;
        element.classList.remove("empty");

      }

    }


    setValue("exAmount", values.amount);
    setValue("exTxn", values.txn);
    setValue("exDateTime", values.dateTime);
    setValue("exSender", values.sender);
    setValue("exApp", values.app);


    setValue(
      "exConfidence",
      values.confidence == null
        ? null
        : (values.confidence * 100).toFixed(1) + "%"
    );

  }


  // ---------- Reset Results ----------

  function resetResults() {

    timelineCard.classList.add("hidden");

    resultSection.classList.add("hidden");

    timelineEl.innerHTML = "";

    guardianAlert.innerHTML = "";

    verdictBox.innerHTML = "";

    waitingBox.classList.add("hidden");


    $("#riskNumber").textContent = "Not available";

    $("#riskFill").style.width = "0%";


    [
      "idMatch",
      "duplicateMatch",
      "amountMatch",
      "timeDifference"
    ].forEach(function (id) {

      setText(id, "Not available");

    });


    $("#matchingWarnings").innerHTML = "";

    $("#verdictReason").textContent = "Not available";

  }


  // ---------- Button State ----------

  function setBusy(state) {

    busy = state;

    verifyBtn.disabled = state || !selectedFile;

    changeBtn.disabled = state;

    removeBtn.disabled = state;

    verifyBtnText.textContent =
      state ? "Verifying…" : "Verify Payment";


    const spinner = verifyBtn.querySelector(".spinner");


    if (state && !spinner) {

      verifyBtn.insertAdjacentHTML(
        "afterbegin",
        '<span class="spinner" aria-hidden="true"></span>'
      );

    }


    if (!state && spinner) {
      spinner.remove();
    }

  }


  // ---------- Main Verification ----------

  async function verify() {

    if (!selectedFile || busy) return;


    clearMessage(uploadMessage);

    resetResults();

    setBusy(true);


    timelineCard.classList.remove("hidden");

    waitingBox.classList.remove("hidden");


    timelineCard.scrollIntoView({
      behavior: "smooth",
      block: "start"
    });


    let data;


    try {

      /*
       * IMPORTANT:
       * MOCK is declared using const in mock.js.
       * Therefore use MOCK directly, not window.MOCK.
       */

      if (
        CONFIG.USE_MOCK &&
        typeof MOCK !== "undefined"
      ) {

        data = await MOCK.verify(selectedFile);

      } else {

        const form = new FormData();

        form.append(
          CONFIG.FIELDS.VERIFY_FILE,
          selectedFile,
          selectedFile.name
        );

        form.append(
          CONFIG.FIELDS.SHOP_ID,
          Session.shopId()
        );


        data = await apiPostForm(
          CONFIG.ENDPOINTS.VERIFY,
          form
        );

      }

    } catch (error) {

      waitingBox.classList.add("hidden");

      timelineCard.classList.add("hidden");

      showMessage(
        uploadMessage,
        "error",
        error.message || "Verification failed. Please try again."
      );

      setBusy(false);

      return;

    }


    waitingBox.classList.add("hidden");


    if (!data || typeof data !== "object") {

      timelineCard.classList.add("hidden");

      showMessage(
        uploadMessage,
        "error",
        "Unexpected response received."
      );

      setBusy(false);

      return;

    }


    // Timeline

    const steps = Array.isArray(data.steps)
      ? data.steps
      : [];


    const normalized = steps.map(normalizeStep);


    const guardianBlockedStep = normalized.find(function (step) {

      return step.isGuardian &&
        step.status.key === "blocked";

    });


    const readerFailed = normalized.some(function (step) {

      return step.id.toLowerCase() === "reader" &&
        step.status.key === "blocked";

    });


    const blocked = Boolean(guardianBlockedStep);


    await renderTimeline(steps, blocked);


    // Guardian Alert

    if (guardianBlockedStep) {

      renderGuardianAlert(
        guardianBlockedStep.info ||
        data.reason ||
        "Guardian blocked this receipt."
      );

    } else if (readerFailed) {

      showMessage(
        guardianAlert,
        "warning",
        "The receipt could not be read completely."
      );

    }


    // Render All Results

    renderVerdict(data);

    renderRisk(data);

    renderMatching(data);

    renderExtracted(data, blocked || readerFailed);


    $("#verdictReason").textContent =
      data.reason || "No explanation provided.";


    resultSection.classList.remove("hidden");


    setBusy(false);

  }


  // ---------- Verify Button ----------

  verifyBtn.addEventListener("click", verify);


})();