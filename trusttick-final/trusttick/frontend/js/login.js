/*
 * TrustTick — demo Login / Signup
 * No real authentication (the backend does not support it).
 * The Shop ID is saved in localStorage and shown on the other pages.
 */
(function () {
  // Already logged in? Go straight to Home.
  if (Session.shopId()) {
    window.location.replace("home.html");
    return;
  }

  const SHOP_ID_PATTERN = /^[A-Za-z0-9_-]{3,30}$/;

  const tabs = {
    login: { tab: $("#tab-login"), panel: $("#panel-login") },
    signup: { tab: $("#tab-signup"), panel: $("#panel-signup") },
  };
  const messageBox = $("#authMessage");

  function switchTab(name) {
    Object.keys(tabs).forEach(function (key) {
      const active = key === name;
      tabs[key].tab.setAttribute("aria-selected", String(active));
      tabs[key].panel.classList.toggle("hidden", !active);
    });
    clearMessage(messageBox);
    const firstInput = tabs[name].panel.querySelector("input");
    if (firstInput) firstInput.focus();
  }

  tabs.login.tab.addEventListener("click", function () { switchTab("login"); });
  tabs.signup.tab.addEventListener("click", function () { switchTab("signup"); });

  function validateShopId(input, errorEl) {
    const value = input.value.trim();
    let error = "";
    if (!value) error = "Please enter your Shop ID.";
    else if (!SHOP_ID_PATTERN.test(value)) error = "Use 3–30 letters, numbers, - or _ (no spaces).";

    input.classList.toggle("invalid", Boolean(error));
    input.setAttribute("aria-invalid", String(Boolean(error)));
    errorEl.textContent = error;
    errorEl.classList.toggle("hidden", !error);
    return error ? null : value;
  }

  function finish(data) {
    if (!Session.save(data)) {
      showMessage(messageBox, "error", "Could not save your Shop ID in this browser (storage may be blocked or in private mode).");
      return;
    }
    window.location.href = "home.html";
  }

  tabs.login.panel.addEventListener("submit", function (e) {
    e.preventDefault();
    const shopId = validateShopId($("#loginShopId"), $("#loginShopIdError"));
    if (!shopId) return;
    finish({ shopId: shopId, shopName: "", createdAt: new Date().toISOString() });
  });

  tabs.signup.panel.addEventListener("submit", function (e) {
    e.preventDefault();
    const shopId = validateShopId($("#signupShopId"), $("#signupShopIdError"));
    if (!shopId) return;
    finish({
      shopId: shopId,
      shopName: $("#signupShopName").value.trim(),
      createdAt: new Date().toISOString(),
    });
  });
})();
