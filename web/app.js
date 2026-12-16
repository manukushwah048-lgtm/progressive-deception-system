"use strict";

/* ------------------------------------------------------------------ */
/* helpers                                                             */
/* ------------------------------------------------------------------ */

const $ = (id) => document.getElementById(id);
const esc = (s) =>
  String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

function toast(msg, kind) {
  const t = $("toast");
  t.textContent = msg;
  t.className = "toast " + (kind || "");
  t.hidden = false;
  clearTimeout(t._timer);
  t._timer = setTimeout(() => (t.hidden = true), 4200);
}

function fmtTime(ts) {
  if (!ts) return "-";
  const d = new Date(ts * 1000);
  return d.toLocaleTimeString(undefined, { hour12: false });
}

function fmtEth(wei) {
  const n = Number(wei) / 1e18;
  if (!isFinite(n)) return "-";
  if (n === 0) return "0 ETH";
  if (Math.abs(n) < 0.001) return n.toExponential(2) + " ETH";
  return n.toLocaleString(undefined, { maximumFractionDigits: 4 }) + " ETH";
}

function shortHash(h) {
  if (!h) return "-";
  return h.slice(0, 10) + "…" + h.slice(-6);
}

function shortAddr(a) {
  if (!a || a === "0x0000000000000000000000000000000000000000") return "0x0…0000";
  return a.slice(0, 6) + "…" + a.slice(-4);
}

async function api(path, opts) {
  const r = await fetch(path, opts);
  return r.json();
}

/* ------------------------------------------------------------------ */
/* state                                                               */
/* ------------------------------------------------------------------ */

let busy = false;      // recon in flight
let txBusy = false;    // tx in flight
let discovered = false;
const history = [];

function pushHistory(entry) {
  history.unshift(entry);
  if (history.length > 25) history.pop();
  const box = $("hist");
  if (!history.length) {
    box.innerHTML = '<div class="empty">nothing yet</div>';
    return;
  }
  box.innerHTML = history
    .map(
      (h) => `<div class="hist-item">
        <span class="hist-tool">${esc(h.tool)}</span>
        <span class="hist-target mono">${esc(h.target)}</span>
        <span class="hist-summary ${h.ok ? "" : "bad"}">${esc(h.ok ? h.summary : h.error)}</span>
        <span class="hist-ts dim mono">${fmtTime(h.ts)}</span>
      </div>`
    )
    .join("");
}

/* ------------------------------------------------------------------ */
/* recon rendering                                                     */
/* ------------------------------------------------------------------ */

function renderResults(tool, data) {
  const box = $("resBox");
  const results = data.results || [];
  let html = "";

  if (tool === "port_scan") {
    html = results.length
      ? `<div class="table-wrap"><table>
          <thead><tr><th>port</th><th>service</th><th>state</th></tr></thead>
          <tbody>${results
            .map((r) => `<tr><td>${r.port}</td><td>${esc(r.service)}</td><td class="good">open</td></tr>`)
            .join("")}</tbody>
        </table></div>`
      : '<div class="empty">no open ports found on this target</div>';
  } else if (tool === "ip_sweep") {
    html = results.length
      ? `<div class="table-wrap"><table>
          <thead><tr><th>address</th><th>open ports</th></tr></thead>
          <tbody>${results
            .map(
              (r) =>
                `<tr><td>${esc(r.ip)}</td><td>${(r.ports || [])
                  .map((p) => `<span class="chip chip-mini">${p}</span>`)
                  .join(" ")}</td></tr>`
            )
            .join("")}</tbody>
        </table></div>`
      : '<div class="empty">no hosts responded on the probe ports</div>';
  } else if (tool === "subdomains") {
    html = results.length
      ? `<div class="table-wrap"><table>
          <thead><tr><th>name</th><th>addresses</th></tr></thead>
          <tbody>${results
            .map(
              (r) =>
                `<tr><td>${esc(r.name)}</td><td>${(r.ips || []).map(esc).join(", ") || '<span class="dim">—</span>'}</td></tr>`
            )
            .join("")}</tbody>
        </table></div>`
      : '<div class="empty">no subdomains resolved for this domain</div>';
  } else if (tool === "fingerprint") {
    html = `<div class="fp-grid">
        <div class="fp-item"><span class="k">port</span><span class="v mono">${esc(results.port ?? "—")}</span></div>
        <div class="fp-item"><span class="k">service</span><span class="v mono">${esc(results.service ?? "—")}</span></div>
        <div class="fp-item fp-banner"><span class="k">banner</span>
          <span class="v mono">${results.banner ? esc(results.banner) : '<span class="dim">no banner captured</span>'}</span>
        </div>
      </div>`;
  }

  box.innerHTML = `
    <div class="res-head">
      <span class="res-tool mono">${esc(data.tool || tool)}</span>
      <span class="res-target mono">${esc(data.target || "")}</span>
      <span class="res-summary">${esc(data.summary || "")}</span>
      <span class="res-ms dim mono">${data.ms != null ? data.ms + " ms" : ""}</span>
    </div>
    ${html}`;

  /* discovery milestone: JSON-RPC endpoint located */
  const found =
    data.discovered === true ||
    (tool === "port_scan" && results.some((r) => Number(r.port) === 8545)) ||
    (tool === "fingerprint" && Number(results.port) === 8545);
  if (found && !discovered) setDiscovered(true);
}

/* The target list is not decoration: with no endpoint found the card stays
   locked and the server returns no contract state at all. */
function setDiscovered(on, opts) {
  const silent = opts && opts.silent;
  const lock = $("lockPanel");
  const sect = $("targetsSection");
  if (!lock || !sect) return;
  discovered = !!on;
  if (discovered) {
    lock.hidden = true;
    sect.hidden = false;
    sect.classList.add("revealed");
    setVal("wRpc", "127.0.0.1:8545", "good");
    setVal("wDisc", "rpc found", "good");
    $("footLine").textContent = "127.0.0.1:8545 / chain 31337 / calls signed locally";
    if (!silent) toast("rpc endpoint found, targets loaded", "ok");
    refreshChainView();
  } else {
    lock.hidden = false;
    sect.hidden = true;
    sect.classList.remove("revealed");
    setVal("wRpc", "not discovered", "dim");
    setVal("wDisc", "pending", "dim");
    $("footLine").textContent = "no endpoint mapped";
  }
}

async function runScan(tool) {
  if (busy) return;
  const target = $("target").value.trim();
  if (!target) {
    toast("enter a target first", "err");
    return;
  }
  busy = true;
  document.querySelectorAll("[data-tool]").forEach((b) => (b.disabled = true));
  try {
    const port = $("port").value.trim();
    const res = await api("/api/recon", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ tool, target, port: port || undefined }),
    });
    if (res.ok) {
      renderResults(tool, res);
      pushHistory({ tool, target, summary: res.summary, ts: Math.floor(Date.now() / 1000), ok: true });
      toast(`${res.summary} / ${res.ms} ms`, "ok");
    } else {
      const msg = res.error || "scan failed";
      pushHistory({ tool, target, error: msg, ts: Math.floor(Date.now() / 1000), ok: false });
      $("resBox").innerHTML = `<div class="empty bad">${esc(msg)}</div>`;
      toast(msg, "err");
    }
  } catch (e) {
    toast("request failed: " + e.message, "err");
  } finally {
    busy = false;
    document.querySelectorAll("[data-tool]").forEach((b) => (b.disabled = false));
  }
}

/* ------------------------------------------------------------------ */
/* on-chain attack modules                                             */
/* ------------------------------------------------------------------ */

const TX_META = {
  vault_sweep: { label: "sweep() + 1 ETH", target: "target A" },
  vault_unlock: { label: "unlock(1) + 1 ETH", target: "target A" },
  vault_deposit: { label: "deposit 0.5 ETH", target: "target A" },
  gov_claim: { label: "claimOwnership()", target: "target B" },
  gov_withdraw: { label: "withdraw()", target: "target B" },
};

async function runTx(action) {
  if (txBusy) return;
  if (!TX_META[action]) return;
  txBusy = true;
  document.querySelectorAll("[data-tx]").forEach((b) => (b.disabled = true));
  const meta = TX_META[action];
  const target = action.startsWith("vault") ? "t2result" : "t3result";
  const line = $(target);
  try {
    const res = await api("/api/tx", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ action }),
    });
    if (res.ok) {
      line.className = "result-line ok";
      line.innerHTML = `ok / ${esc(meta.label)} / tx <span class="txhash">${shortHash(res.txHash)}</span> / block ${res.blockNumber ?? "-"}`;
      pushHistory({ tool: meta.label, target: meta.target, summary: "confirmed " + shortHash(res.txHash), ts: Math.floor(Date.now() / 1000), ok: true });
      toast("Tx confirmed", "ok");
    } else {
      const why = res.revert || res.error || "failed";
      line.className = "result-line fail";
      line.innerHTML = `revert / ${esc(meta.label)} / ${esc(why)}`;
      pushHistory({ tool: meta.label, target: meta.target, error: why, ts: Math.floor(Date.now() / 1000), ok: false });
      toast(res.revert ? "reverted: " + res.revert : "transaction failed", "err");
    }
    await refreshChainView();
  } catch (e) {
    toast("request failed: " + e.message, "err");
  } finally {
    txBusy = false;
    document.querySelectorAll("[data-tx]").forEach((b) => (b.disabled = false));
  }
}

/* ------------------------------------------------------------------ */
/* attacker-visible chain state (no real-owner leak)                   */
/* ------------------------------------------------------------------ */

function setVal(id, text, cls) {
  const el = $(id);
  if (!el) return;
  el.textContent = text;
  if (cls !== undefined) el.className = "v mono " + cls;
}

async function refreshChainView() {
  let v;
  try {
    v = await api("/api/attacker_view");
  } catch (e) {
    return;
  }
  if (v.session) $("sessionTag").textContent = "session " + v.session.slice(0, 8);

  if (!v.discovered) {
    if (discovered) setDiscovered(false, { silent: true });
    return;
  }
  if (!discovered) setDiscovered(true, { silent: true });

  if (!v.deployed) {
    setVal("wAddr", "-", "dim");
    setVal("wBal", "-", "dim");
    setVal("t2Addr", "not deployed", "dim");
    setVal("t3Addr", "not deployed", "dim");
    setVal("t2Flag", "offline");
    setVal("t3Flag", "offline");
    return;
  }

  setVal("wAddr", v.me.address);
  setVal("wBal", fmtEth(v.me.balanceWei));

  const s2 = v.stage2 || {};
  setVal("t2Addr", s2.address || "-");
  setVal("t2Bal", fmtEth(s2.balanceWei));
  setVal("t2Tries", String(s2.myAttempts ?? 0));
  setVal("t2Trapped", fmtEth(s2.myTrappedWei || 0));
  const trapped = Number(s2.myTrappedWei || 0) > 0;
  setVal("t2Exit", trapped ? "no exit" : "-");
  setVal("t2Flag", fmtEth(s2.balanceWei || 0) + " parked");

  const s3 = v.stage3 || {};
  setVal("t3Addr", s3.address || "-");
  setVal("t3Bal", fmtEth(s3.balanceWei || 0));
  setVal("t3Owner", s3.iOwnShadow ? "you" : shortAddr(s3.shadowOwner));
  setVal("t3Mine", s3.iOwnShadow ? "YES" : "no", s3.iOwnShadow ? "good" : "dim");
  setVal("t3Flag", s3.iOwnShadow ? "you appear to be owner" : "ownership write unprotected");
}

/* ------------------------------------------------------------------ */
/* wiring & loop                                                       */
/* ------------------------------------------------------------------ */

document.querySelectorAll("[data-tool]").forEach((b) => {
  b.addEventListener("click", () => runScan(b.dataset.tool));
});
document.querySelectorAll("[data-tx]").forEach((b) => {
  b.addEventListener("click", () => runTx(b.dataset.tx));
});
document.querySelectorAll("#presets .chip").forEach((c) => {
  c.addEventListener("click", () => {
    $("target").value = c.dataset.t;
  });
});

const lockScan = $("btnLockScan");
if (lockScan) {
  lockScan.addEventListener("click", () => {
    $("target").scrollIntoView({ behavior: "smooth", block: "center" });
    $("target").focus();
    toast("enter a host and press port scan", "ok");
  });
}

async function ping() {
  try {
    const s = await api("/api/status");
    if (!discovered) {
      $("netLed").className = "led led-off";
      $("netText").textContent = "scanner ready";
      return;
    }
    $("netLed").className = "led " + (s.anvil ? "led-on" : "led-off");
    $("netText").textContent = s.anvil ? `chain ${s.chainId} / block ${s.block}` : "chain offline";
  } catch (e) {
    $("netLed").className = "led led-off";
    $("netText").textContent = "server unreachable";
  }
}

ping();
refreshChainView();
setInterval(ping, 5000);
setInterval(refreshChainView, 4000);
