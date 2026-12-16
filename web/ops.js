"use strict";

const $ = (id) => document.getElementById(id);
const esc = (s) =>
  String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

function fmtEth(wei) {
  const n = Number(wei) / 1e18;
  if (!isFinite(n)) return "-";
  if (n === 0) return "0 ETH";
  if (n < 0.001) return n.toExponential(2) + " ETH";
  return n.toLocaleString(undefined, { maximumFractionDigits: 4 }) + " ETH";
}

function shortAddr(a) {
  if (!a || a === "0x0000000000000000000000000000000000000000") return "0x0";
  return a.slice(0, 6) + "\u2026" + a.slice(-4);
}

function shortHash(h) {
  if (!h) return "-";
  return h.slice(0, 10) + "\u2026" + h.slice(-6);
}

function fmtTime(ts) {
  if (!ts) return "-";
  return new Date(ts * 1000).toLocaleTimeString(undefined, { hour12: false });
}

const ACTION_SHORT = {
  stage2_sweep: "sweep()",
  stage2_receive: "receive()",
  stage2_unlock: "unlock()",
  stage2_withdraw_bait: "withdrawBait()",
  stage2_release: "releaseTrappedFunds()",
  stage3_claim: "claimOwnership()",
  stage3_withdraw_attacker: "withdraw() by attacker",
  stage3_withdraw_owner: "withdraw() by owner",
  stage3_receive: "receive()",
};

function toast(msg, kind) {
  const t = $("toast");
  t.textContent = msg;
  t.className = "toast " + (kind || "");
  t.hidden = false;
  clearTimeout(t._timer);
  t._timer = setTimeout(() => (t.hidden = true), 3500);
}

async function api(path, opts) {
  const r = await fetch(path, opts);
  return r.json();
}

let status = null;
let busy = false;
let warned = false;

async function refreshStatus() {
  try {
    status = await api("/api/status");
  } catch (e) {
    status = { anvil: false };
  }
  const led = $("netLed");
  const txt = $("netText");
  if (status.anvil) {
    led.className = "led led-on";
    txt.textContent = `chain ${status.chainId} / block ${status.block}`;
    $("footChain").textContent = `${status.chainId} @ 127.0.0.1:8545`;
  } else {
    led.className = "led led-off";
    txt.textContent = "chain offline";
    $("footChain").textContent = "offline";
  }
  if (status.anvil && !status.contracts && !warned) {
    warned = true;
    toast("contracts are not deployed, run redeploy", "err");
  }
}

async function refreshState() {
  let state;
  try {
    state = await api("/api/state");
  } catch (e) {
    return;
  }
  if (!state.deployed) {
    ["s2Balance", "s2Trapped", "s2Attempts", "s2Drained", "statBait"].forEach((id) => ($(id).textContent = "-"));
    return;
  }

  const hp = state.honeypot;
  const va = state.variant;

  $("s2Balance").textContent = fmtEth(hp.balanceWei);
  $("s2Trapped").textContent = fmtEth(hp.trappedWei);
  $("s2Attempts").textContent = String(hp.attempts ?? 0);
  $("s2Drained").textContent = hp.drained ? "yes" : "no";
  $("s2Drained").className = "v mono " + (hp.drained ? "bad" : "good");

  $("statBait").textContent = fmtEth((Number(hp.balanceWei) || 0) + (Number(va.balanceWei) || 0));
}

async function refreshMechanics() {
  let m;
  try {
    m = await api("/api/mechanics");
  } catch (e) {
    return;
  }
  if (!m.deployed) {
    $("mechCompare").textContent = "-";
    $("mechPasses").textContent = "-";
    $("mechPasses").className = "mech-badge";
    $("mechProof2").textContent = "waiting for chain";
    $("mechProof3").textContent = "waiting for chain";
    $("mechBody").innerHTML = '<tr><td colspan="4" class="empty">contracts not deployed</td></tr>';
    return;
  }

  const s2 = m.stage2 || {};
  const s3 = m.stage3 || {};

  $("mechCompare").textContent = s2.comparison || "-";
  const badge = $("mechPasses");
  badge.textContent = s2.passes ? "would pass" : "blocked";
  badge.className = "mech-badge " + (s2.passes ? "bad" : "good");
  $("mechProof2").textContent =
    "The deposit is added to the balance before the guard runs, so v >= B + v is false " +
    "for every v while the contract holds bait. The payout line never executes.";

  $("mechSlot0").textContent = shortAddr(s3.realOwner);
  $("mechSlot1").textContent = shortAddr(s3.shadowOwner);
  $("mechGetter").textContent = shortAddr(s3.ownerFn);
  $("mechClaims").textContent = String(s3.claims ?? 0);
  $("mechProof3").textContent =
    `claimOwnership() writes slot 1. withdraw() compares msg.sender against slot 0. ` +
    `${s3.claims ?? 0} claim(s) recorded, none of them can withdraw.`;

  $("mechBody").innerHTML = (m.deception || [])
    .map(
      (d) => `<tr>
        <td class="mono">${esc(d.surface)}</td>
        <td class="mono">${esc(d.attacker_sees)}</td>
        <td class="mono">${esc(d.truth)}</td>
        <td>${esc(d.note)}</td>
      </tr>`
    )
    .join("");
}

async function refreshAttacks() {
  let data;
  try {
    data = await api("/api/attacks");
  } catch (e) {
    return;
  }
  const c = data.counts || {};
  $("aAttempts").textContent = c.attempts ?? 0;
  $("aReverted").textContent = c.reverted ?? 0;

  const body = $("strikesBody");
  const ev = data.events || [];
  if (!ev.length) {
    body.innerHTML = '<tr><td colspan="7" class="empty">no transactions yet</td></tr>';
    return;
  }
  body.innerHTML = ev
    .slice(0, 50)
    .map((e) => {
      const who = e.who === "owner" ? "owner" : "attacker";
      const detail = e.ok ? shortHash(e.txHash) : esc(e.revert || "reverted");
      return `<tr>
        <td class="mono">${fmtTime(e.ts)}</td>
        <td class="mono ${who}">${e.stage ?? "-"}</td>
        <td class="mono">${esc(ACTION_SHORT[e.action] || e.action || "-")}</td>
        <td class="${e.ok ? "good" : "bad"}">${e.ok ? "ok" : "revert"}</td>
        <td class="mono">${e.blockNumber ?? "-"}</td>
        <td class="mono gas">${e.gasUsed ? Number(e.gasUsed).toLocaleString() : "-"}</td>
        <td class="mono ${e.ok ? "txhash" : "bad"}">${detail}</td>
      </tr>`;
    })
    .join("");
}

async function refreshAttackers() {
  let info;
  try {
    info = await api("/api/attacker");
  } catch (e) {
    return;
  }
  $("statSessions").textContent = info.sessionCount ?? "-";
  $("statRecon").textContent = info.totalRecon ?? "-";

  const list = $("sessionList");
  const sessions = (info.sessions || []).slice(0, 6);
  if (!sessions.length) {
    list.innerHTML = '<div class="empty">no sessions yet</div>';
    return;
  }
  list.innerHTML = sessions
    .map(
      (s) => `<div class="session-row">
        <div class="session-top">
          <span class="mono sid">${esc(s.sid)}</span>
          <span class="dim mono">${fmtTime(s.lastSeen)}</span>
        </div>
        <div class="session-line">
          <span class="mono">${esc(s.ip || "-")}</span>
          <span>${s.reconCount ?? 0} scans</span>
          <span>${s.actions ?? 0} actions</span>
        </div>
        <div class="session-line dim">
          <span class="mono">${esc(s.lastTool || "-")}</span>
          <span class="mono">${esc(s.lastTarget || "-")}</span>
        </div>
      </div>`
    )
    .join("");
}

async function refreshPortal() {
  let data;
  try {
    data = await api("/api/portal_events");
  } catch (e) {
    return;
  }
  const c = data.counts || {};
  $("pProbes").textContent = c.probe ?? 0;
  $("pLockouts").textContent = c.bruteforce ?? 0;
  $("pUnlocks").textContent = c.unlock ?? 0;
  $("pDecoys").textContent = c.decoy ?? 0;

  const body = $("portalBody");
  const creds = data.creds || [];
  if (!creds.length) {
    body.innerHTML = '<tr><td colspan="4" class="empty">no login attempts</td></tr>';
    return;
  }
  body.innerHTML = creds
    .slice()
    .reverse()
    .slice(0, 20)
    .map(
      (r) => `<tr>
        <td class="mono">${fmtTime(r.ts)}</td>
        <td class="mono">${esc(r.username || "")}</td>
        <td class="mono dim">${esc(r.password || "")}</td>
        <td class="mono">${esc(String(r.session || "").slice(0, 8))}</td>
      </tr>`
    )
    .join("");
}

async function runAction(action) {
  if (busy) return;
  busy = true;
  const line = action.startsWith("stage2") ? $("s2result") : $("s3result");
  try {
    const res = await api("/api/tx", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ action }),
    });
    if (res.ok) {
      line.className = "result-line ok";
      line.textContent = `ok / ${res.label} / ${shortHash(res.txHash)}`;
      toast("transaction confirmed", "ok");
    } else {
      line.className = "result-line fail";
      line.textContent = `failed / ${res.label} / ${res.revert || res.error || "error"}`;
      toast(res.revert ? "reverted: " + res.revert : "transaction failed", "err");
    }
    await tick();
  } finally {
    busy = false;
  }
}

async function redeploy() {
  if (!confirm("Reset the chain and redeploy both traps? Current chain state and logs are lost.")) return;
  const btn = $("btnReset");
  btn.disabled = true;
  btn.textContent = "deploying";
  try {
    const res = await api("/api/deploy", { method: "POST" });
    if (res.ok) toast("deployed", "ok");
    else toast("deploy failed: " + (res.error || "").slice(-120), "err");
  } catch (e) {
    toast("deploy failed: " + e.message, "err");
  }
  btn.disabled = false;
  btn.textContent = "redeploy";
  warned = false;
  await tick();
}

document.querySelectorAll("[data-action]").forEach((b) => {
  b.addEventListener("click", () => runAction(b.dataset.action));
});
$("btnReset").addEventListener("click", redeploy);

let ticking = false;
async function tick() {
  if (ticking) return;
  ticking = true;
  try {
    await refreshStatus();
    if (status && status.anvil) {
      await Promise.all([
        refreshState(),
        refreshMechanics(),
        refreshAttacks(),
        refreshAttackers(),
        refreshPortal(),
      ]);
    } else {
      await Promise.all([refreshAttackers(), refreshAttacks(), refreshPortal()]);
    }
  } finally {
    ticking = false;
  }
}

tick();
setInterval(tick, 3000);
