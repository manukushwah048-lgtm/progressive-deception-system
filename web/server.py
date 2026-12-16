#!/usr/bin/env python3
"""
PDS Dashboard server — Progressive Deception System live demo.

Zero external dependencies (stdlib only). It proxies the local Anvil node
through `cast` (Foundry CLI) and serves the web UI.

Routes:
  GET  /                      -> web/index.html  (attacker console)
  GET  /ops?key=<OPS_KEY>     -> web/ops.html    (observer console; 404 without the key)
  GET  /portal                -> web/portal.html (bait portal / victim lure)
  GET  /style.css             -> web/style.css
  GET  /app.js                -> web/app.js      (attacker console logic)
  GET  /ops.js                -> web/ops.js      (operator console logic)
  GET  /portal.js             -> web/portal.js   (bait portal logic)
  GET  /api/status            -> anvil up? chain id, block, contracts, balances
  GET  /api/state             -> full live state of registry + honeypots
  GET  /api/logs              -> decoded on-chain events (interactions, registrations)
  GET  /api/activity          -> attacker activity timeline (recon + portal + on-chain)
  GET  /api/attacker          -> attacker session intel
  GET  /api/portal_events     -> bait portal events + captured credential probes
  GET  /api/attacks           -> every tx attempt on the traps (incl. reverts) + stats
  GET  /api/attacker_view     -> attacker-visible chain state (no real-owner leak)
  POST /api/recon             -> run a recon scan (port_scan, ip_sweep, subdomains, fingerprint)
  POST /api/tx                -> execute an attack/withdraw action via cast send
  POST /api/deploy            -> anvil_reset + forge script deploy
  POST /api/portal            -> record a bait portal event (probe / bruteforce / unlock / decoy)
  GET  /api/test              -> forge test -vvv output

Run:  python3 web/server.py [--port 8080]
"""

import hmac
import json
import os
import re
import secrets
import shutil
import signal
import subprocess
import sys
import threading
import time
import urllib.request
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import recon

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WEB = os.path.join(ROOT, "web")
RPC = "http://127.0.0.1:8545"
PORT = 8080
HOST = os.environ.get("PDS_HOST", "127.0.0.1")


def _resolve_tool(name):
    """Find a Foundry binary even when the server was started without ~/.foundry/bin on PATH."""
    candidates = [
        os.path.expanduser(f"~/.foundry/bin/{name}"),
        f"/home/{os.environ.get('SUDO_USER', '')}/.foundry/bin/{name}" if os.environ.get("SUDO_USER") else "",
        shutil.which(name) or "",
    ]
    for c in candidates:
        if c and os.path.isfile(c) and os.access(c, os.X_OK):
            return c
    return name


TOOLS = {n: _resolve_tool(n) for n in ("cast", "forge", "anvil")}


def _load_ops_key():
    """Observer passphrase. Never exposed to the attacker-facing pages."""
    key = (os.environ.get("PDS_OPS_KEY") or "").strip()
    if key:
        return key
    path = os.path.join(ROOT, ".ops_key")
    try:
        if os.path.exists(path):
            existing = open(path).read().strip()
            if existing:
                return existing
    except OSError:
        pass
    key = secrets.token_hex(8)
    try:
        with open(path, "w") as fh:
            fh.write(key + "\n")
        os.chmod(path, 0o600)
    except OSError:
        pass
    return key


OPS_KEY = _load_ops_key()
OPS_COOKIE = "pds_ops"

# The attacker only learns the contract addresses after their OWN session has
# found the JSON-RPC listener. This is enforced here, not in the page: the
# attacker API returns no targets until the port is discovered.
DISCOVERY_PORT = 8545

OWNER_PK = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
ATTACKER_PK = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d"
ATTACKER_ADDR = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8"
OWNER_ADDR = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"

# keccak256 of event signatures (precomputed with `cast keccak`)
EVENT_TOPICS = {
    "AttackerInteraction": "0x2a58e0724649c5c9e07748e6d3f4034fea636d398f69cf7bb596d3a393b251c5",
    "StageRegistered": "0xa85dedccbe7134cd70b562afcd0c94a4b93259d8653508480614894f0db1dac0",
    "StageDeactivated": "0x803b667f4b07d647666c25dc76617740182c107945a5980ed5ad4b077a7854e1",
    "OwnershipClaimed": "0xecc717caa84c9daa46bb6b26d28ecb71e7a9c80028f5bac1983acf4f698c863e",
    "AttackAttempted": "0xb5149dc56d62fea5132c76bf43afcae1fa1aa6bc3a52b9840d8d56e6e7740672",
    "BaitWithdrawn": "0x0c40380a2ecd13149303b71e0be8efa82a37bb3064f34e4f0d21a09d084080eb",
}
TOPIC_BY_HASH = {v: k for k, v in EVENT_TOPICS.items()}

MIME = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".png": "image/png",
    ".svg": "image/svg+xml",
}

LOCK = threading.Lock()

# attacker tracking
RECON_LOG = []
RECON_LOCK = threading.Lock()
SESSIONS = {}
SESSIONS_LOCK = threading.Lock()
PORTAL_LOG = []
PORTAL_LOCK = threading.Lock()
TX_LOG = []  # every tx attempt on the traps, incl. reverted ones (reverts leave no chain log)
TX_LOCK = threading.Lock()


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def sh(cmd, timeout=60, env=None, cwd=ROOT):
    full_env = dict(os.environ)
    if env:
        full_env.update(env)
    cmd = list(cmd)
    cmd[0] = TOOLS.get(cmd[0], cmd[0])
    try:
        p = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout, env=full_env, cwd=cwd
        )
        return p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired:
        return 124, "", f"timed out after {timeout}s"
    except FileNotFoundError:
        return 127, "", f"'{cmd[0]}' not found — is Foundry on the server's PATH?"


def rpc(method, params=None):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params or []}).encode()
    req = urllib.request.Request(RPC, body, {"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return json.loads(resp.read().decode())
    except Exception:
        return None


def contract_addresses():
    """Parse the latest deploy broadcast artifact."""
    p = os.path.join(ROOT, "broadcast", "DeployStage2.s.sol", "31337", "run-latest.json")
    if not os.path.exists(p):
        return None
    try:
        data = json.load(open(p))
    except Exception:
        return None
    out = {}
    for tx in data.get("transactions", []):
        if tx.get("transactionType") == "CREATE":
            out[tx["contractName"]] = tx["contractAddress"]
    if not all(k in out for k in ("DeceptionRegistry", "HoneypotStage2", "HoneypotVariantShadow")):
        return None
    return out


def cast_call(addr, sig, *args):
    rc, out, err = sh(["cast", "call", addr, sig, *args, "--rpc-url", RPC])
    if rc != 0:
        return None
    return out.strip()


def word(hexdata, i):
    """i-th 32-byte word of a hex string as int. None-safe: 0 when unavailable."""
    if not hexdata or not isinstance(hexdata, str):
        return 0
    h = hexdata[2:] if hexdata.startswith("0x") else hexdata
    try:
        return int(h[i * 64 : (i + 1) * 64], 16)
    except Exception:
        return 0


def cast_balance(addr):
    rc, out, err = sh(["cast", "balance", addr, "--rpc-url", RPC])
    if rc != 0:
        return 0
    try:
        return int(out.strip())
    except Exception:
        return 0


def cast_storage(addr, slot):
    """Raw storage word. The defender's way to read private state without an ABI getter."""
    rc, out, err = sh(["cast", "storage", addr, str(slot), "--rpc-url", RPC])
    if rc != 0:
        return None
    return out.strip()


# ---------------------------------------------------------------------------
# state
# ---------------------------------------------------------------------------

def get_state():
    addrs = contract_addresses()
    if not addrs:
        return {"deployed": False}
    reg, hp, var = addrs["DeceptionRegistry"], addrs["HoneypotStage2"], addrs["HoneypotVariantShadow"]

    def call(addr, sig, *args):
        return cast_call(addr, sig, *args)

    # registry
    stage2_raw = call(reg, "stages(uint8)", "2")
    stage3_raw = call(reg, "stages(uint8)", "3")
    registry = {
        "owner": hex_addr(call(reg, "owner()")),
        "stageCount": word(call(reg, "stageCount()"), 0),
        "isNode_hp": word(call(reg, "isDeceptionNode(address)", hp), 0) == 1,
        "isNode_var": word(call(reg, "isDeceptionNode(address)", var), 0) == 1,
        "stage2_active": word(stage2_raw, 2) == 1 if stage2_raw else None,
        "stage3_active": word(stage3_raw, 2) == 1 if stage3_raw else None,
    }

    # honeypot stage 2 — each value is read once; the old version called
    # cast twice per field, which doubled subprocess load on every refresh.
    hp_balance = cast_balance(hp)
    hp_trapped_raw = call(hp, "totalTrapped()")
    hp_attempts_raw = call(hp, "totalAttempts()")
    hp_drained_raw = call(hp, "isDrained()")
    hp_my_trapped_raw = call(hp, "trappedFunds(address)", ATTACKER_ADDR)
    hp_my_attempts_raw = call(hp, "getAttemptCount(address)", ATTACKER_ADDR)
    honeypot = {
        "address": hp,
        "balanceWei": hp_balance,
        "trappedWei": word(hp_trapped_raw, 0),
        "attempts": word(hp_attempts_raw, 0),
        "myTrappedWei": word(hp_my_trapped_raw, 0),
        "myAttempts": word(hp_my_attempts_raw, 0),
        "drained": word(hp_drained_raw, 0) == 1,
        "owner": hex_addr(call(hp, "owner()")),
        "lastCaller": hex_addr(call(hp, "lastCaller()")),
    }

    # variant shadow — the real owner has no public getter (that would give the
    # trap away), so the observer reads storage slot 0 directly.
    var_balance = cast_balance(var)
    slot0 = cast_storage(var, 0)
    slot1 = cast_storage(var, 1)
    var_claims_raw = call(var, "totalClaims()")
    var_claimed_raw = call(var, "hasClaimed(address)", ATTACKER_ADDR)
    variant = {
        "address": var,
        "balanceWei": var_balance,
        "shadowOwner": hex_addr(call(var, "owner()")),
        "realOwner": hex_addr(slot0),
        "slot0": slot0,
        "slot1": slot1,
        "hasClaimed": word(var_claimed_raw, 0) == 1,
        "claims": word(var_claims_raw, 0),
        "lastClaimant": hex_addr(call(var, "lastClaimant()")),
    }

    return {
        "deployed": True,
        "registry": registry,
        "honeypot": honeypot,
        "variant": variant,
        "attacker": ATTACKER_ADDR,
        "owner": OWNER_ADDR,
    }


def hex_addr(w):
    return "0x" + w[-40:] if w else None


def decode_interaction(topics, data):
    attacker = hex_addr(topics[1])
    stage = word(topics[2], 0)
    # indexed bytes4 is left-aligned in the topic word (first 4 bytes)
    selector = "0x" + (topics[3][2:] if topics[3].startswith("0x") else topics[3])[:8]
    h = data[2:] if data.startswith("0x") else data
    # abi: (bytes data, uint256 gasCost, uint256 timestamp)
    # head: [offset(32)][gasCost(32)][timestamp(32)], tail: [length(32)][payload...]
    offset = int(h[0:64], 16) * 2          # bytes tail start -> hex chars
    length = int(h[offset : offset + 64], 16)
    payload = h[offset + 64 : offset + 64 + length * 2]
    gas_cost = int(h[64:128], 16)
    timestamp = int(h[128:192], 16)
    return {
        "attacker": attacker,
        "stage": stage,
        "selector": selector,
        "calldata": "0x" + payload if payload else "0x",
        "gasCost": gas_cost,
        "timestamp": timestamp,
    }


def get_logs():
    addrs = contract_addresses()
    if not addrs:
        return {"events": [], "registered": [], "deployed": False}
    reg = addrs["DeceptionRegistry"]
    rc, out, err = sh(["cast", "logs", "--from-block", "0", "--json", "--rpc-url", RPC])
    if rc != 0:
        return {"events": [], "registered": [], "deployed": True, "error": err[:200]}
    try:
        logs = json.loads(out)
    except Exception:
        return {"events": [], "registered": [], "deployed": True, "error": "log parse failed"}

    events, registered = [], []
    for lg in logs:
        if lg.get("address", "").lower() != reg.lower():
            continue
        t0 = lg["topics"][0]
        name = TOPIC_BY_HASH.get(t0.lower())
        if name == "AttackerInteraction":
            ev = decode_interaction(lg["topics"], lg.get("data", "0x"))
            ev.update(
                blockNumber=word(lg.get("blockNumber", "0x0"), 0),
                txHash=lg.get("transactionHash"),
            )
            events.append(ev)
        elif name == "StageRegistered":
            registered.append(
                {
                    "stage": word(lg["topics"][1], 0),
                    "contract": hex_addr(lg["topics"][2]),
                    "block": word(lg.get("blockNumber", "0x0"), 0),
                }
            )
    events.sort(key=lambda e: e["blockNumber"])
    registered.sort(key=lambda r: r["stage"])
    return {"events": events, "registered": registered, "deployed": True}


# ---------------------------------------------------------------------------
# actions
# ---------------------------------------------------------------------------

REVERT_RE = re.compile(r"revert(?:ed)?(?:\s*\([^)]*\))?:\s*(.+)", re.I | re.S)


def clean_revert(text):
    """Turn a cast/JSON-RPC failure blob into the human revert string.

    cast reports reverts in two shapes:
      - pre-broadcast: {"success": false, "errors": [{"message": "Failed to estimate gas: ... execution reverted: X, data: \"0x...\""}]}
      - mined:         {"status": "0x0", "revertReason": "X, data: \"0x...\""}
    Both carry an ABI-encoded payload after ', data:' which is useless to a human.
    """
    if not text:
        return None
    t = str(text)
    for marker in (", data:", '", data:', "', data:"):
        if marker in t:
            t = t.split(marker)[0]
    m = REVERT_RE.search(t)
    if m:
        t = m.group(1)
    t = t.strip().strip('"').strip()
    return t[:180] or None


def _extract_json(out, err):
    """cast --json writes the error blob to stdout even when it exits non-zero."""
    for raw in (out, err):
        if not raw or not raw.strip():
            continue
        raw = raw.strip()
        try:
            return json.loads(raw)
        except Exception:
            m = re.search(r"\{.*\}", raw, re.S)
            if m:
                try:
                    return json.loads(m.group(0))
                except Exception:
                    continue
    return None

ACTIONS = {
    "stage2_sweep": {
        "label": "Stage 2 · sweep() attempt",
        "contract": "HoneypotStage2",
        "sig": "sweep()",
        "args": [],
        "value": "1ether",
        "key": ATTACKER_PK,
        "who": "attacker",
    },
    "stage2_receive": {
        "label": "Stage 2 · send ETH (receive)",
        "contract": "HoneypotStage2",
        "sig": None,
        "args": [],
        "value": "0.5ether",
        "key": ATTACKER_PK,
        "who": "attacker",
    },
    "stage2_unlock": {
        "label": "Stage 2 · unlock(1) attempt",
        "contract": "HoneypotStage2",
        "sig": "unlock(uint256)",
        "args": ["1"],
        "value": "1ether",
        "key": ATTACKER_PK,
        "who": "attacker",
    },
    "stage2_withdraw_bait": {
        "label": "Stage 2 · owner withdrawBait()",
        "ops_only": True,
        "contract": "HoneypotStage2",
        "sig": "withdrawBait()",
        "args": [],
        "value": None,
        "key": OWNER_PK,
        "who": "owner",
    },
    "stage2_release": {
        "label": "Stage 2 · owner releaseTrappedFunds",
        "ops_only": True,
        "contract": "HoneypotStage2",
        "sig": "releaseTrappedFunds(address)",
        "args": [ATTACKER_ADDR],
        "value": None,
        "key": OWNER_PK,
        "who": "owner",
    },
    "stage3_claim": {
        "label": "Stage 3 · claimOwnership()",
        "contract": "HoneypotVariantShadow",
        "sig": "claimOwnership()",
        "args": [],
        "value": None,
        "key": ATTACKER_PK,
        "who": "attacker",
    },
    "stage3_withdraw_attacker": {
        "label": "Stage 3 · attacker withdraw()",
        "contract": "HoneypotVariantShadow",
        "sig": "withdraw()",
        "args": [],
        "value": None,
        "key": ATTACKER_PK,
        "who": "attacker",
    },
    "stage3_withdraw_owner": {
        "label": "Stage 3 · owner withdraw()",
        "ops_only": True,
        "contract": "HoneypotVariantShadow",
        "sig": "withdraw()",
        "args": [],
        "value": None,
        "key": OWNER_PK,
        "who": "owner",
    },
}

CONTRACT_STAGE = {"HoneypotStage2": 2, "HoneypotVariantShadow": 3}


def _value_wei(v):
    """'1ether' -> 1000000000000000000 (only the forms used in ACTIONS)."""
    if not v:
        return 0
    if isinstance(v, str) and v.endswith("ether"):
        try:
            return int(round(float(v[:-5]) * 10**18))
        except ValueError:
            return 0
    try:
        return int(v)
    except (TypeError, ValueError):
        return 0


def record_attack(sid, spec, result):
    """Store every tx attempt (success or revert) for the ops strike feed.

    Reverted transactions leave no EVM log, so the only way the observer
    dashboard can see a failed attack is this server-side record.
    """
    entry = {
        "ts": int(time.time()),
        "session": sid,
        "kind": "attack",
        "action": result.get("action"),
        "label": spec["label"],
        "who": spec["who"],
        "stage": CONTRACT_STAGE.get(spec["contract"], 0),
        "contract": spec["contract"],
        "ok": bool(result.get("ok")),
        "revert": result.get("revert"),
        "txHash": result.get("txHash"),
        "blockNumber": result.get("blockNumber"),
        "valueWei": _value_wei(spec.get("value")),
        "mined": bool(result.get("txHash")),
        "gasUsed": result.get("gasUsed"),
    }
    with TX_LOCK:
        TX_LOG.append(entry)
        del TX_LOG[:-400]
    if spec["who"] == "attacker" and sid:
        with SESSIONS_LOCK:
            s = SESSIONS.get(sid)
            if s:
                s["actions"] += 1
                s["lastSeen"] = int(time.time())
                s["lastTool"] = "on-chain attack"
                s["lastTarget"] = f"stage {entry['stage']} · {result.get('action')}"


ATTACKER_ALIASES = {
    # The attacker console calls the same routines under neutral names: an
    # opponent inspecting their own page must not read "stage 2 / stage 3".
    "vault_sweep": "stage2_sweep",
    "vault_unlock": "stage2_unlock",
    "vault_deposit": "stage2_receive",
    "gov_claim": "stage3_claim",
    "gov_withdraw": "stage3_withdraw_attacker",
}


def run_action(action_id, sid=None, ops=False):
    action_id = ATTACKER_ALIASES.get(action_id, action_id)
    addrs = contract_addresses()
    if not addrs:
        return {"ok": False, "error": "Contracts not deployed. Press Reset network in the observer console."}
    spec = ACTIONS.get(action_id)
    if not spec:
        return {"ok": False, "error": f"unknown action {action_id}"}

    # Separation of duties: owner-side recovery keys never sign a request that
    # came from the attacker-facing console.
    if spec.get("ops_only") and not ops:
        return {
            "ok": False,
            "action": action_id,
            "label": spec["label"],
            "who": "owner",
            "error": "forbidden: owner actions are only available from the observation deck",
        }

    addr = addrs[spec["contract"]]

    cmd = ["cast", "send", "--json", addr]
    if spec["sig"]:
        cmd.append(spec["sig"])
        cmd.extend(spec["args"])
    cmd += ["--private-key", spec["key"], "--rpc-url", RPC]
    if spec["value"]:
        cmd += ["--value", spec["value"]]
    if spec["who"] == "attacker":
        # A dApp always supplies a gas limit; more importstly this makes a
        # reverted strike a REAL mined transaction with a hash and burnt gas,
        # instead of a client-side estimate failure that never touches the chain.
        cmd += ["--gas-limit", "300000"]

    rc, out, err = sh(cmd, timeout=90)
    result = {"ok": False, "action": action_id, "label": spec["label"], "who": spec["who"]}
    parsed = _extract_json(out, err)

    if parsed is not None:
        if parsed.get("success") is False:
            errors = parsed.get("errors") or []
            msg = str(errors[0].get("message") or "") if errors else ""
            reason = clean_revert(msg)
            result["revert"] = reason
            result["error"] = ("REVERTED: " + reason) if reason else (msg[:300] or "cast failed")
        else:
            status = str(parsed.get("status") or "")
            result["ok"] = status in ("0x1", "1", "0X1")
            result["txHash"] = parsed.get("transactionHash")
            bn = parsed.get("blockNumber")
            result["blockNumber"] = int(bn, 16) if isinstance(bn, str) and bn.startswith("0x") else (bn or 0)
            gas = parsed.get("gasUsed")
            result["gasUsed"] = int(gas, 16) if isinstance(gas, str) and gas.startswith("0x") else (gas or 0)
            result["mined"] = bool(result["txHash"])
            if not result["ok"]:
                reason = clean_revert(parsed.get("revertReason"))
                result["revert"] = reason
                result["error"] = "REVERTED: " + (reason or "execution reverted")
    else:
        result["error"] = ((err or out).strip()[:400]) or "cast produced no output"

    record_attack(sid, spec, result)
    return result


# ---------------------------------------------------------------------------
# deploy / test
# ---------------------------------------------------------------------------

def redeploy():
    res = rpc("anvil_reset", [])
    if res is None:
        return {"ok": False, "error": "Anvil is not running (start it with ./run.sh)"}
    rc, out, err = sh(
        ["forge", "script", "script/DeployStage2.s.sol", "--rpc-url", RPC, "--broadcast"],
        timeout=180,
        env={"PRIVATE_KEY": OWNER_PK},
    )
    if rc != 0:
        return {"ok": False, "error": (err or out)[-600:]}
    if "ONCHAIN EXECUTION COMPLETE" not in out:
        return {"ok": False, "error": "forge script did not complete broadcast: " + (err or out)[-600:]}
    addrs = contract_addresses()
    return {"ok": True, "contracts": addrs}


def run_tests():
    rc, out, err = sh(["forge", "test", "-vvv"], timeout=120)
    text = (out or "") + (("\n[stderr]\n" + err) if err else "")
    return {"ok": rc == 0, "output": text[-6000:]}


# ---------------------------------------------------------------------------
# attacker recon / session tracking
# ---------------------------------------------------------------------------

SID_RE = re.compile(r"[0-9a-f]{12}")


def ensure_session(handler):
    """Return the attacker session id from the pds_att cookie, creating one."""
    sid = None
    for part in handler.headers.get("Cookie", "").split(";"):
        part = part.strip()
        if part.startswith("pds_att="):
            sid = part[len("pds_att="):]
            break
    if not sid or not SID_RE.fullmatch(sid):
        sid = uuid.uuid4().hex[:12]
    now = int(time.time())
    with SESSIONS_LOCK:
        s = SESSIONS.get(sid)
        if s is None:
            SESSIONS[sid] = {
                "sid": sid,
                "firstSeen": now,
                "lastSeen": now,
                "ip": handler.client_address[0],
                "userAgent": handler.headers.get("User-Agent", "")[:160],
                "actions": 0,
                "reconCount": 0,
            }
        else:
            s["lastSeen"] = now
    return sid


def log_recon(sid, tool, target, status, summary, detail=None):
    entry = {
        "ts": int(time.time()),
        "session": sid,
        "kind": "recon",
        "tool": tool,
        "target": target,
        "status": status,
        "summary": summary,
        "detail": detail,
    }
    with RECON_LOCK:
        RECON_LOG.append(entry)
        del RECON_LOG[:-200]
    with SESSIONS_LOCK:
        s = SESSIONS.get(sid)
        if s:
            s["actions"] += 1
            s["reconCount"] += 1
            s["lastSeen"] = int(time.time())
            s["lastTool"] = tool
            s["lastTarget"] = target
    return entry


def run_recon(sid, body):
    """Dispatch a recon scan request and record it as attacker activity."""
    tool = (body.get("tool") or "").strip()
    target = (body.get("target") or "").strip()
    if not target:
        return {"ok": False, "error": "missing target"}
    t0 = time.time()
    try:
        if tool == "port_scan":
            res = recon.port_scan(target)
            summary = f"{len(res)} open port(s)" if res else "no open ports"
        elif tool == "ip_sweep":
            res = recon.ip_sweep(target)
            summary = f"{len(res)} host(s) alive" if res else "no hosts alive"
        elif tool == "subdomains":
            res = recon.subdomain_finder(target)
            summary = f"{len(res)} name(s) resolved" if res else "no subdomains found"
        elif tool == "fingerprint":
            port = int(body.get("port") or 0)
            res = recon.fingerprint(target, port)
            summary = res.get("banner") or res.get("service") or "no banner"
        else:
            return {"ok": False, "error": f"unknown tool: {tool}"}
    except recon.ReconError as e:
        log_recon(sid, tool, target, "blocked", str(e))
        return {"ok": False, "error": str(e)}
    except Exception as e:
        log_recon(sid, tool, target, "error", str(e)[:200])
        return {"ok": False, "error": str(e)[:200]}
    ms = int((time.time() - t0) * 1000)

    # Discovery milestone: this session has located the chain interface.
    found_rpc = False
    if tool == "port_scan" and isinstance(res, list):
        found_rpc = any(int(r.get("port") or 0) == DISCOVERY_PORT for r in res)
    elif tool == "fingerprint":
        found_rpc = int(body.get("port") or 0) == DISCOVERY_PORT
    if found_rpc:
        with SESSIONS_LOCK:
            s = SESSIONS.get(sid)
            if s:
                s["discoveredRpc"] = True
                s["discoveredAt"] = int(time.time())

    log_recon(sid, tool, target, "ok", f"{summary} ({ms}ms)", {"results": res, "ms": ms})
    return {
        "ok": True,
        "tool": tool,
        "target": target,
        "summary": summary,
        "ms": ms,
        "results": res,
        "discovered": found_rpc or session_has_rpc(sid),
    }


def record_portal(handler, body):
    """Record a bait portal event (probe / bruteforce / unlock / decoy).

    The portal is the "victim lure": a fake company sign-in page that
    feeds attacker activity into the ops console.
    """
    ptype = (body.get("type") or "probe").strip()
    if ptype == "count":
        with PORTAL_LOCK:
            return {"ok": True, "probeCount": sum(1 for e in PORTAL_LOG if e["type"] == "probe")}
    sid = ensure_session(handler)
    meta = body.get("clientMeta") or {}
    extra = body.get("extra") or {}
    entry = {
        "ts": int(time.time()),
        "session": sid,
        "kind": "portal",
        "type": ptype,
        "stage": int(body.get("stage") or 0),
        "username": (body.get("username") or "")[:64],
        "password": (body.get("password") or "")[:128],
        "detail": (extra.get("detail") or "")[:160],
        "ua": (meta.get("ua") or handler.headers.get("User-Agent", ""))[:160],
        "lang": (meta.get("lang") or "")[:24],
        "screen": (meta.get("screen") or "")[:24],
    }
    with PORTAL_LOCK:
        PORTAL_LOG.append(entry)
        del PORTAL_LOG[:-400]
    with SESSIONS_LOCK:
        s = SESSIONS.get(sid)
        if s:
            s["actions"] += 1
            s["lastSeen"] = int(time.time())
            s["lastTool"] = "portal"
            s["lastTarget"] = entry["username"] or "portal"
    with PORTAL_LOCK:
        probe_count = sum(1 for e in PORTAL_LOG if e["type"] == "probe")
    return {"ok": True, "probeCount": probe_count}


def portal_events():
    """Bait portal telemetry for the ops console (newest first)."""
    with PORTAL_LOCK:
        log = list(PORTAL_LOG)
    counts = {"probe": 0, "bruteforce": 0, "unlock": 0, "decoy": 0}
    creds = []
    for e in log:
        counts[e["type"]] = counts.get(e["type"], 0) + 1
        if e["type"] == "probe" and e.get("username"):
            creds.append(
                {
                    "username": e["username"],
                    "password": e["password"],
                    "ts": e["ts"],
                    "session": e["session"],
                    "lang": e.get("lang", ""),
                    "screen": e.get("screen", ""),
                }
            )
    log.sort(key=lambda e: e.get("ts", 0), reverse=True)
    return {
        "events": log[:200],
        "counts": counts,
        "total": len(log),
        "creds": creds[-80:],
    }


def attack_events():
    """Attacker strike feed for the ops console (newest first).

    Includes reverted attempts — the single most interesting signal in a
    deception system, because a revert means the trap engaged.
    """
    with TX_LOCK:
        log = list(TX_LOG)
    counts = {
        "attempts": len(log),
        "confirmed": sum(1 for e in log if e["ok"]),
        "reverted": sum(1 for e in log if not e["ok"]),
        "attackerAttempts": sum(1 for e in log if e["who"] == "attacker"),
        "attackerReverted": sum(1 for e in log if e["who"] == "attacker" and not e["ok"]),
    }
    att = counts["attackerAttempts"]
    effectiveness = round(counts["attackerReverted"] / att * 100) if att else 0
    log.sort(key=lambda e: e.get("ts", 0), reverse=True)
    return {
        "events": log[:200],
        "counts": counts,
        "total": len(log),
        "effectiveness": effectiveness,
    }


def session_has_rpc(sid):
    """Has this attacker session located the JSON-RPC listener yet?"""
    with SESSIONS_LOCK:
        s = SESSIONS.get(sid) or {}
        return bool(s.get("discoveredRpc"))


def attacker_view(handler):
    """Chain state as the ATTACKER legitimately sees it.

    Deliberately excludes the real owner of the shadow contract — the
    information asymmetry between attacker and defender is part of the demo.
    A session that has not found :8545 gets no target list at all.
    """
    sid = ensure_session(handler)
    if not session_has_rpc(sid):
        return {"deployed": False, "discovered": False, "locked": True}
    addrs = contract_addresses()
    if not addrs:
        return {"deployed": False, "discovered": True, "locked": False}
    hp, var = addrs["HoneypotStage2"], addrs["HoneypotVariantShadow"]
    t2_raw = cast_call(hp, "trappedFunds(address)", ATTACKER_ADDR)
    att_raw = cast_call(hp, "getAttemptCount(address)", ATTACKER_ADDR)
    shadow = hex_addr(cast_call(var, "owner()"))
    return {
        "deployed": True,
        "discovered": True,
        "locked": False,
        "me": {"address": ATTACKER_ADDR, "balanceWei": cast_balance(ATTACKER_ADDR)},
        "stage2": {
            "address": hp,
            "balanceWei": cast_balance(hp),
            "myAttempts": word(att_raw, 0) if att_raw else 0,
            "myTrappedWei": word(t2_raw, 0) if t2_raw else 0,
        },
        "stage3": {
            "address": var,
            "balanceWei": cast_balance(var),
            "shadowOwner": shadow,
            "iOwnShadow": bool(shadow) and shadow.lower() == ATTACKER_ADDR.lower(),
        },
    }


def get_activity():
    """Merged attacker timeline: recon + portal + tx strikes + on-chain traps."""
    with RECON_LOCK:
        recon_entries = list(RECON_LOG)
    with PORTAL_LOCK:
        portal_entries = list(PORTAL_LOG)
    items = [
        {
            "ts": e["ts"],
            "session": e["session"],
            "kind": "recon",
            "tool": e["tool"],
            "target": e["target"],
            "status": e["status"],
            "summary": e["summary"],
        }
        for e in recon_entries
    ]
    for e in portal_entries:
        items.append(
            {
                "ts": e["ts"],
                "session": e["session"],
                "kind": "portal",
                "tool": e["type"],
                "target": e.get("username") or "",
                "status": f"stage{e.get('stage', 1)}",
                "summary": e.get("detail") or f"portal {e['type']}",
            }
        )
    with TX_LOCK:
        tx_entries = list(TX_LOG)
    for e in tx_entries:
        items.append(
            {
                "ts": e["ts"],
                "session": e.get("session"),
                "kind": "attack",
                "tool": e["action"],
                "target": f"stage{e.get('stage', 0)}",
                "status": "confirmed" if e["ok"] else "reverted",
                "summary": e.get("revert") or e["label"],
            }
        )
    chain = get_logs()
    for ev in chain.get("events", []):
        items.append(
            {
                "ts": ev.get("timestamp") or 0,
                "session": None,
                "kind": "chain",
                "tool": f"stage{ev.get('stage')}",
                "target": ev.get("selector") or "",
                "status": "on-chain",
                "summary": f"interaction on stage {ev.get('stage')} via {ev.get('selector')}",
            }
        )
    items.sort(key=lambda x: x.get("ts") or 0, reverse=True)
    return {"items": items[:120], "count": len(items)}


def attacker_info():
    """Attacker session intel for the ops console."""
    with SESSIONS_LOCK:
        sessions = [dict(s) for s in SESSIONS.values()]
    with RECON_LOCK:
        total_recon = len(RECON_LOG)
    sessions.sort(key=lambda s: s.get("lastSeen", 0), reverse=True)
    return {"sessions": sessions, "sessionCount": len(sessions), "totalRecon": total_recon}


def mechanics():
    """Observer-only: why each trap works, with live numbers.

    This is the part a marker can check against reality: the numbers come from
    the running chain, not from a slide.
    """
    addrs = contract_addresses()
    if not addrs:
        return {"deployed": False}
    hp, var = addrs["HoneypotStage2"], addrs["HoneypotVariantShadow"]

    bal = cast_balance(hp)
    probe = 10**18
    balance_after = bal + probe

    slot0 = cast_storage(var, 0)
    slot1 = cast_storage(var, 1)
    owner_fn = hex_addr(cast_call(var, "owner()"))

    with TX_LOCK:
        last = dict(TX_LOG[-1]) if TX_LOG else None

    return {
        "deployed": True,
        "stage2": {
            "address": hp,
            "balanceWei": bal,
            "totalAttempts": word(cast_call(hp, "totalAttempts()"), 0),
            "totalTrappedWei": word(cast_call(hp, "totalTrapped()"), 0),
            "rule": 'require(msg.value >= address(this).balance, "Honeypot: send more ETH")',
            "probeWei": probe,
            "balanceIfProbeSent": balance_after,
            "comparison": f"{probe / 1e18:.2f} ETH >= {balance_after / 1e18:.2f} ETH",
            "passes": probe >= balance_after,
            "proof": (
                "Any deposit v>0 makes the balance B+v, so the test compares v with B+v "
                "and is false for every v while B>0. v=0 fails too. The success branch "
                "is unreachable as long as the contract holds a non-zero balance. At B=0 "
                "sweep() only returns the caller's own deposit."
            ),
            "capture": (
                "receive() and unlock() DO accept ETH and credit trappedFunds[msg.sender]; "
                "that balance is only payable to the deployer via releaseTrappedFunds() "
                "or withdrawBait()."
            ),
            "lastAttempt": last,
        },
        "stage3": {
            "address": var,
            "slot0": slot0,
            "slot1": slot1,
            "realOwner": hex_addr(slot0),
            "shadowOwner": hex_addr(slot1),
            "ownerFn": owner_fn,
            "decoyMatchesShadow": owner_fn == hex_addr(slot1),
            "claims": word(cast_call(var, "totalClaims()"), 0),
        },
        "deception": [
            {
                "surface": "owner()",
                "attacker_sees": owner_fn,
                "truth": hex_addr(slot0),
                "note": "The public getter reads slot 1 (the decoy).",
            },
            {
                "surface": "withdraw() guard",
                "attacker_sees": "msg.sender == owner",
                "truth": "msg.sender == _realOwner (slot 0)",
                "note": "Same identifier, two different storage slots.",
            },
            {
                "surface": "sweep()",
                "attacker_sees": "'send more ETH' - looks like a sizing mistake",
                "truth": "success branch unreachable while balance > 0",
                "note": "Balance disorder: msg.value is already counted before the test.",
            },
            {
                "surface": "plain transfer",
                "attacker_sees": "deposit accepted",
                "truth": "funds are captured and only the deployer can release them",
                "note": "The real loss is the deposit, not the failed drain.",
            },
        ],
    }


PAGE_404 = (
    "<!doctype html><meta charset=utf-8><title>404 Not Found</title>"
    "<body style='font-family:system-ui;background:#0b1116;color:#e2eaf2;padding:48px'>"
    "<h1>404 Not Found</h1><p>The requested URL was not found on this server.</p></body>"
)


# ---------------------------------------------------------------------------
# http handler
# ---------------------------------------------------------------------------

class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def _send(self, code, body, ctype="application/json; charset=utf-8", cookie=None, headers=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        if cookie:
            self.send_header("Set-Cookie", f"pds_att={cookie}; HttpOnly; Path=/; SameSite=Lax")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _json(self, obj, code=200):
        self._send(code, json.dumps(obj))

    # -- observer authentication ------------------------------------------
    def _cookie(self, name):
        raw = self.headers.get("Cookie") or ""
        for part in raw.split(";"):
            k, _, v = part.strip().partition("=")
            if k == name:
                return v
        return None

    def _is_ops(self):
        token = self._cookie(OPS_COOKIE)
        return bool(token) and hmac.compare_digest(token, OPS_KEY)

    def _hide(self):
        """Observer routes answer exactly like a missing file when unauthenticated."""
        self._send(404, PAGE_404, "text/html; charset=utf-8")

    OBSERVER_GET = {
        "/api/state": get_state,
        "/api/logs": get_logs,
        "/api/activity": get_activity,
        "/api/attacker": attacker_info,
        "/api/portal_events": portal_events,
        "/api/attacks": attack_events,
        "/api/mechanics": mechanics,
        "/api/test": run_tests,
    }

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        try:
            return self.route_get(path, parse_qs(parsed.query))
        except Exception as exc:  # never drop the socket on an internal error
            return self._json({"error": f"{type(exc).__name__}: {exc}"}, 500)

    def route_get(self, path, query):
        if path in ("/", "/index.html"):
            sid = ensure_session(self)
            return self._send(200, open(os.path.join(WEB, "index.html"), "rb").read(), MIME[".html"], cookie=sid)

        # ---- observer surface: unreachable without the operator key ----
        if path in ("/ops", "/ops.html"):
            if not self._is_ops():
                key = (query.get("key") or [""])[0]
                if key and hmac.compare_digest(key, OPS_KEY):
                    cookie = f"{OPS_COOKIE}={OPS_KEY}; HttpOnly; Path=/; SameSite=Strict; Max-Age=43200"
                    return self._send(302, "", "text/plain", headers={"Location": "/ops", "Set-Cookie": cookie})
                return self._hide()
            return self._send(200, open(os.path.join(WEB, "ops.html"), "rb").read(), MIME[".html"])

        if path == "/ops.js":
            if not self._is_ops():
                return self._hide()
            return self._send(200, open(os.path.join(WEB, "ops.js"), "rb").read(), MIME[".js"])

        if path in self.OBSERVER_GET:
            if not self._is_ops():
                return self._json({"error": "not found"}, 404)
            return self._json(self.OBSERVER_GET[path]())

        # ---- attacker-visible surface ----
        if path in ("/portal", "/portal.html"):
            sid = ensure_session(self)
            return self._send(200, open(os.path.join(WEB, "portal.html"), "rb").read(), MIME[".html"], cookie=sid)
        if path == "/portal.js":
            return self._send(200, open(os.path.join(WEB, "portal.js"), "rb").read(), MIME[".js"])
        if path == "/style.css":
            return self._send(200, open(os.path.join(WEB, "style.css"), "rb").read(), MIME[".css"])
        if path == "/app.js":
            return self._send(200, open(os.path.join(WEB, "app.js"), "rb").read(), MIME[".js"])
        if path == "/api/status":
            block = rpc("eth_blockNumber")
            chain = rpc("eth_chainId")
            sid = ensure_session(self)
            in_scope = self._is_ops() or session_has_rpc(sid)
            return self._json(
                {
                    "anvil": block is not None,
                    "chainId": int(chain["result"], 16) if chain else None,
                    "block": int(block["result"], 16) if block else None,
                    "contracts": contract_addresses() if in_scope else None,
                    "rpc": RPC if in_scope else None,
                }
            )
        if path == "/api/attacker_view":
            sid = ensure_session(self)
            data = attacker_view(self)
            data["session"] = sid
            return self._send(200, json.dumps(data), cookie=sid)
        self._send(404, "not found", "text/plain")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        try:
            body = json.loads(self.rfile.read(length).decode() or "{}")
        except Exception:
            body = {}
        path = urlparse(self.path).path
        try:
            return self.route_post(path, body)
        except Exception as exc:
            return self._json({"ok": False, "error": f"{type(exc).__name__}: {exc}"}, 500)

    def route_post(self, path, body):
        if path == "/api/tx":
            sid = ensure_session(self)
            ops = self._is_ops()
            # No endpoint found, no targets in scope: the attacker cannot call
            # contracts that their own reconnaissance has not exposed.
            if not ops and not session_has_rpc(sid):
                return self._json(
                    {
                        "ok": False,
                        "error": "target not in scope: no JSON-RPC endpoint discovered",
                    },
                    403,
                )
            return self._json(run_action(body.get("action", ""), sid, ops=ops))
        if path == "/api/recon":
            sid = ensure_session(self)
            return self._json(run_recon(sid, body))
        if path == "/api/portal":
            return self._json(record_portal(self, body))
        if path == "/api/deploy":
            if not self._is_ops():
                return self._json({"ok": False, "error": "not found"}, 404)
            return self._json(redeploy())
        self._send(404, "not found", "text/plain")


def main():
    global PORT, HOST
    if "--port" in sys.argv:
        PORT = int(sys.argv[sys.argv.index("--port") + 1])
    if "--host" in sys.argv:
        HOST = sys.argv[sys.argv.index("--host") + 1]
    server = ThreadingHTTPServer((HOST, PORT), Handler)
    print(f"[pds] chain proxy        : {RPC}")
    print(f"[pds] attacker console   : http://{HOST}:{PORT}/")
    print(f"[pds] victim lure        : http://{HOST}:{PORT}/portal")
    print(f"[pds] observer console   : http://{HOST}:{PORT}/ops?key={OPS_KEY}")
    print(f"[pds] observer key file  : {os.path.join(ROOT, '.ops_key')}")

    def stop(*_):
        threading.Thread(target=server.shutdown).start()

    signal.signal(signal.SIGINT, stop)
    signal.signal(signal.SIGTERM, stop)
    server.serve_forever()


if __name__ == "__main__":
    main()
