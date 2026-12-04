/*
 * TrustTick — shared helpers used by every page
 * (session / Shop ID, API calls, small DOM utilities)
 */

/* ---------- Session (demo only: no real authentication) ---------- */
const Session = {
  KEY: "trusttick_session",

  get() {
    try {
      const raw = localStorage.getItem(this.KEY);
      return raw ? JSON.parse(raw) : null;
    } catch (e) {
      return null;
    }
  },

  save(data) {
    try {
      localStorage.setItem(this.KEY, JSON.stringify(data));
      return true;
    } catch (e) {
      return false;
    }
  },

  clear() {
    try { localStorage.removeItem(this.KEY); } catch (e) { /* ignore */ }
  },

  shopId() {
    const s = this.get();
    return s && s.shopId ? s.shopId : null;
  },

  // Call on every protected page: sends the vendor back to login if no Shop ID
  require() {
    if (!this.shopId()) {
      window.location.replace("index.html");
      return false;
    }
    return true;
  },
};

/* ---------- DOM helpers ---------- */
function $(selector, root) { return (root || document).querySelector(selector); }
function $all(selector, root) { return Array.from((root || document).querySelectorAll(selector)); }

function escapeHtml(value) {
  return String(value == null ? "" : value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function formatBytes(bytes) {
  if (bytes < 1024) return bytes + " B";
  if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + " KB";
  return (bytes / (1024 * 1024)).toFixed(2) + " MB";
}

function fileExtension(name) {
  const parts = String(name).toLowerCase().split(".");
  return parts.length > 1 ? parts.pop() : "";
}

// Renders an alert box into `container`. type: success | error | info | warning
function showMessage(container, type, text) {
  const icons = { success: "✓", error: "!", info: "i", warning: "!" };
  container.innerHTML =
    '<div class="alert alert-' + type + '" role="' + (type === "error" ? "alert" : "status") + '">' +
    '<span class="alert-icon" aria-hidden="true">' + icons[type] + "</span>" +
    "<span>" + escapeHtml(text) + "</span></div>";
}

function clearMessage(container) { container.innerHTML = ""; }

/* ---------- Header (Shop ID, logout, mock banner) ---------- */
function initHeader() {
  const shopId = Session.shopId();
  $all("[data-shop-id]").forEach(function (el) { el.textContent = shopId || "—"; });

  const logout = $("#logoutBtn");
  if (logout) {
    logout.addEventListener("click", function () {
      Session.clear();
      window.location.href = "index.html";
    });
  }

  if (CONFIG.USE_MOCK) {
    const banner = document.createElement("div");
    banner.className = "mock-banner";
    banner.textContent = "MOCK DATA — backend is not being called (CONFIG.USE_MOCK = true)";
    document.body.prepend(banner);
  }
}

/* ---------- API ---------- */
class ApiError extends Error {
  constructor(message, status, data) {
    super(message);
    this.status = status;
    this.data = data;
  }
}

// Pulls a readable message out of common backend error shapes
// (FastAPI {detail}, {error}, {message}, or a validation list)
function extractErrorMessage(data, fallback) {
  if (!data) return fallback;
  if (typeof data === "string") return data;
  const d = data.detail !== undefined ? data.detail : (data.error !== undefined ? data.error : data.message);
  if (typeof d === "string") return d;
  if (Array.isArray(d)) {
    return d.map(function (item) {
      if (typeof item === "string") return item;
      const where = Array.isArray(item.loc) ? item.loc.join(" › ") + ": " : "";
      return where + (item.msg || JSON.stringify(item));
    }).join("; ");
  }
  if (d && typeof d === "object") return d.message || JSON.stringify(d);
  return fallback;
}

// POSTs multipart form data and returns parsed JSON (throws ApiError on failure)
async function apiPostForm(path, formData) {
  const controller = new AbortController();
  const timer = setTimeout(function () { controller.abort(); }, CONFIG.REQUEST_TIMEOUT_MS);
  const url = CONFIG.API_BASE_URL.replace(/\/+$/, "") + path;

  let response;
  try {
    response = await fetch(url, { method: "POST", body: formData, signal: controller.signal });
  } catch (err) {
    clearTimeout(timer);
    if (err.name === "AbortError") {
      throw new ApiError("The server took too long to respond. Please try again.", 0, null);
    }
    throw new ApiError("Could not reach the server. Check your internet connection or whether the backend is running.", 0, null);
  }
  clearTimeout(timer);

  let data = null;
  const text = await response.text();
  if (text) {
    try { data = JSON.parse(text); } catch (e) { data = text; }
  }

  if (!response.ok) {
    throw new ApiError(extractErrorMessage(data, "Request failed (HTTP " + response.status + ")."), response.status, data);
  }
  return data;
}

document.addEventListener("DOMContentLoaded", initHeader);
