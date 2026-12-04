/*
 * TrustTick — Home page
 * (Shop ID in the header is filled in by common.js)
 */
(function () {
  const session = Session.get();
  if (session && session.shopName) {
    $("#welcomeTitle").textContent = "Salaam, " + session.shopName;
  }
})();
