/* Company portal. Sign-in attempts, lockouts and decoy pages are
 * recorded server-side and shown in the operator console. */
(function () {
  "use strict";

  var DECOY_CREDS = {
    "admin": "admin",
    "root": "toor",
    "administrator": "password",
    "it": "letmein",
    "sysadmin": "s3cret"
  };
  var LOCKOUT_AFTER = 3;

  var form = document.getElementById("loginForm");
  var userEl = document.getElementById("pUser");
  var passEl = document.getElementById("pPass");
  var btnEl = document.getElementById("pBtn");
  var errBox = document.getElementById("pError");
  var lockBox = document.getElementById("pLocked");
  var decoyBox = document.getElementById("pDecoy");
  var panel = document.getElementById("pPanel");
  var outEl = document.getElementById("pOutput");

  var DECOY_DATA = {
    db:  "postgres://ro@db-02.internal:5432/customers\n" +
         "export DUMP = /srv/backup/customers_2024-08.sql (2.1 GiB)\n" +
         "tables: customers(48210) payments(19304) employees(312)",
    api: "sk-live-9f2c71b4de083a6f5c19d2e47b88a1c6 (rotated)\n" +
         "stripe: sk_test_51Hq2wE9jW3 (sandbox)\n" +
         "maps: AIzaSyB7-DECOYS-3x8nQw4 (revoked)",
    ssh: "deploy@10.0.0.7  id_ed25519  (fingerprint: ba:3f:19:0c:de:00:11)\n" +
         "root@bastion-02  rsa 2048  (fingerprint: 77:de:ce:9b:21:af:04)"
  };

  function api(url, body, cb) {
    fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body || {})
    }).then(function (r) { return r.json(); })
      .then(cb)
      .catch(function () { cb({ ok: false, probeCount: 0 }); });
  }

  function record(type, stage, extra) {
    api("/api/portal", {
      type: type,
      stage: stage,
      username: userEl.value,
      password: passEl.value,
      extra: extra || {},
      clientMeta: {
        lang: navigator.language || "",
        screen: (window.screen ? window.screen.width + "x" + window.screen.height : ""),
        ua: navigator.userAgent || ""
      }
    }, function () {});
  }

  function resetBoxes() {
    errBox.hidden = true;
    lockBox.hidden = true;
    decoyBox.hidden = true;
  }

  function showBox(el, extraClass) {
    resetBoxes();
    el.hidden = false;
    el.className = "portal-box " + extraClass;
  }

  function showError() {
    showBox(errBox, "error");
  }

  function showLocked() {
    showBox(lockBox, "locked");
  }

  function unlock() {
    resetBoxes();
    userEl.disabled = true;
    passEl.disabled = true;
    btnEl.disabled = true;
    btnEl.textContent = "Signed in";
    showBox(decoyBox, "decoy");
    panel.hidden = false;
    outEl.hidden = true;
  }

  function submit(ev) {
    ev.preventDefault();
    var u = userEl.value.trim();
    var p = passEl.value;
    if (!u || !p) return;

    if (Object.prototype.hasOwnProperty.call(DECOY_CREDS, u) && DECOY_CREDS[u] === p) {
      record("unlock", 2, { detail: "decoy credential accepted" });
      unlock();
      return;
    }

    record("probe", 1, {});
    api("/api/portal", { type: "count" }, function (res) {
      if (res.probeCount >= LOCKOUT_AFTER) {
        record("bruteforce", 1, { detail: "lockout triggered after " + LOCKOUT_AFTER + " failed attempts" });
        showLocked();
      } else {
        showError();
      }
    });
  }

  form.addEventListener("submit", submit);

  Array.prototype.forEach.call(document.querySelectorAll(".decoy-btn"), function (b) {
    b.addEventListener("click", function () {
      var key = b.getAttribute("data-decoy");
      record("decoy", 3, { detail: "decoy secret opened: " + key });
      outEl.textContent = DECOY_DATA[key] || "";
      outEl.hidden = false;
    });
  });
})();

