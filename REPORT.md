# Progressive Deception System — Project Report

**Project type:** blockchain-based deception (honeypot) network, local lab
**Stack:** Solidity + Foundry (anvil, forge, cast) · Python stdlib server · HTML/CSS/JS consoles
**Chain:** local anvil, chain id 31337, `http://127.0.0.1:8545`

---

## 1. Abstract

This project builds a **progressive deception system**: a controlled environment that
invites an attacker to break in through three increasingly convincing stages, records
every action they take, and never grants real access. Two separate front-ends exist —
an **attacker console** and a private **observer console**. The blockchain is not
decoration: it is the tamper-evident evidence layer, and the traps themselves are
enforced by Solidity, not by the web application.

---

## 2. Objectives

1. Demonstrate three classes of deception in one coherent system.
2. Make the traps **execute** on-chain rather than be simulated in a UI.
3. Produce evidence an investigator can trust (immutable, independently verifiable).
4. Separate attacker and observer surfaces so the deception is not revealed by the tooling.
5. Document the honest limits of on-chain evidence.

---

## 3. Architecture

```
attacker console   /             recon — recon + exploit buttons
bait portal        /portal       fake corporate login (stage 1)
observer console   /ops?key=…    private; returns 404 without the operator key
        │
        ▼
  web/server.py  ──► anvil (EVM, chain 31337)
        │              ├─ DeceptionRegistry      tamper-evident event log
        │              ├─ HoneypotStage2         balance disorder (stage 2)
        │              └─ HoneypotVariantShadow  variable shadowing (stage 3)
        ▼
  off-chain telemetry (JSON) — reconstructs activity the chain cannot hold
```

Deployed addresses on the running lab:

| contract | address |
|---|---|
| DeceptionRegistry | `0x5FbDB2315678afecb367f032d93F642f64180aa3` |
| HoneypotStage2 | `0xe7f1725E7734CE288F8367e1Bb143E90bb3F0512` |
| HoneypotVariantShadow | `0xCf7Ed3AccA5a467e9e704C703E8D87F634fB0Fc9` |

---

## 4. The three stages

### Stage 1 — credential lure (`/portal`)
A believable intranet login. Every submitted username/password is recorded with
timestamp and session. A plausible password only triggers a decoy "unlock" event.
No real authorisation is ever granted.

### Stage 2 — balance disorder (`HoneypotStage2.sol`)
The contract exposes a public function that appears to contain a bug in the
attacker's favour:

```solidity
require(msg.value >= address(this).balance, "Honeypot: send more ETH");
```

**Why it can never succeed:** the EVM credits `msg.value` to
`address(this).balance` *before* the function body executes. If the vault holds `B`
and the attacker sends `v`, the comparison becomes `v >= B + v`, which is false for
every `v > 0` (and for `v = 0` while `B > 0`). The success branch is unreachable for
everyone, including the owner.

**Where the loss actually is:** `receive()` and `unlock()` accept ETH and credit
`trappedFunds[msg.sender]`. Those funds are payable only to the deployer through
`releaseTrappedFunds()`. The attacker's real loss is the **deposit**, not the failed
drain — the trap inverts the expected outcome.

### Stage 3 — variable shadowing (`HoneypotVariantShadow.sol`)
Two similar identifiers occupy two different storage slots:

| slot | variable | visibility | read by |
|---|---|---|---|
| 0 | `_realOwner` | private, no getter | `withdraw()` |
| 1 | `owner` | public getter | `claimOwnership()`, explorers |

`claimOwnership()` writes slot 1; `withdraw()` authorises against slot 0. The attacker
"takes ownership", their tooling and a block explorer confirm `owner() == attacker`,
and `withdraw()` still reverts. The earlier build exposed `getRealOwner()`; it was
removed because a single call could diff the two owners and expose the decoy.

---

## 5. Why blockchain is used (technical justification)

1. **Tamper-evident record.** Every successful interaction emits
   `InteractionLogged(attacker, selector, gas, timestamp)` in `DeceptionRegistry`.
   History cannot be rewritten afterwards — including by the operator.
2. **The deception executes.** A revert in `sweep()` is the EVM refusing, not a
   scripted label. It is independently verifiable with `cast receipt <hash>`.
3. **Cryptographic asymmetry.** The attacker signs with their own key; there is no
   admin override that "blocks" them. The trap holds because of code and key
   ownership.
4. **Documented limitation.** The EVM records what *succeeded*; a reverted
   transaction rolls back its own logs, so failed attempts leave nothing on-chain.
   This is precisely why the system also keeps off-chain telemetry. Combining both
   is a design requirement, not a workaround.

---

## 6. Attacker / observer separation

Enforced in `web/server.py`, not in CSS:

- `/ops`, `/ops.js`, `/api/state`, `/api/logs`, `/api/activity`, `/api/attacks`,
  `/api/mechanics`, `/api/test`, `/api/deploy` → **404** without the operator key.
- Owner-only actions (`withdrawBait`, `releaseTrappedFunds`, owner `withdraw`) are
  rejected from the attacker path.
- **Targets are gated on discovery.** Until the attacker's own session finds the
  JSON-RPC port, `/api/attacker_view` returns
  `{"deployed": false, "discovered": false, "locked": true}` and `/api/tx` returns
  `403 target not in scope: no JSON-RPC endpoint discovered`.
- The attacker page never names the deception: targets appear as `TreasuryVault` and
  `GovernanceProxy`, action ids are `vault_*` / `gov_*` and are mapped to the internal
  stage actions server-side.

---

## 7. Verification performed

Observed on the running lab:

| check | result |
|---|---|
| `/ops` without key | `404` |
| `/api/state` without key | `404` |
| fresh session `attacker_view` | `{"deployed": false, "discovered": false, "locked": true}` |
| `/api/tx` before discovery | `403 target not in scope: no JSON-RPC endpoint discovered` |
| port scan `127.0.0.1` | `3 open port(s)` — 5432 postgres, 8080 http-proxy, 8545 json-rpc; `discovered: true` |
| `sweep()` after discovery | mined revert, tx `0xc7b70c0f0482fbf65cab51d196fa3724fdf6597a359b7c966363b351fe4bd9c3`, block 40, gas 99544, reason `Honeypot: send more ETH` |
| `/api/mechanics` stage 2 | `"1.00 ETH >= 6.00 ETH"`, `passes: false` |
| `/api/mechanics` stage 3 | slot 0 `0xf39f…2266`, slot 1 decoy, `decoyMatchesShadow: true` |
| `forge test` | 26 passed, 0 failed (run before the web-layer changes; contracts unchanged since) |

**Not verified:** the observer panel and progressive reveal were checked at API and
JavaScript-syntax level (`node --check`), not visually in a browser; the `vault_*`
alias path was not exercised after the final server restart.

---

## 8. How to run

```bash
cd "/home/noone/pds-blockchain(new)"
./run.sh                 # anvil + deploy + consoles, prints the observer URL
./run.sh --no-browser    # same without opening a browser
```

Then:

| surface | URL |
|---|---|
| attacker console | `http://127.0.0.1:8080/` |
| bait portal | `http://127.0.0.1:8080/portal` |
| observer console | `http://127.0.0.1:8080/ops?key=$(cat .ops_key)` |

Stop everything with `Ctrl+C`. Tests: `forge test`.
Proof outside the UI:

```bash
cast receipt <txhash> --rpc-url http://127.0.0.1:8545   # status 0 = reverted
cast storage <shadow> 0 --rpc-url http://127.0.0.1:8545  # real owner
cast call  <shadow> "owner()(address)" --rpc-url http://127.0.0.1:8545
```

---

## 9. Demo script for the teacher

1. "This is a progressive deception system: three stages, one attacker console, one
   private observer console."
2. Show `/` — no targets are listed, only a scan form.
3. Run **Port scan** on `127.0.0.1` → `8545 json-rpc` found → target cards appear.
   "The list is real: the API returns nothing until this session discovers the port."
4. **sweep() + 1 ETH** → revert `Honeypot: send more ETH`, with a real tx hash and block.
5. **deposit 0.5 ETH** → success. "This is the real loss — the deposit. The drain is
   mathematically impossible."
6. **claimOwnership()** → success, `owner()` shows the attacker.
   **withdraw()** → revert. "The public owner is a decoy in slot 1."
7. Observer console → **traps**: live comparison, slot 0 vs slot 1, deception table.
8. Close with the honest limit: reverted txs roll back their logs, so on-chain evidence
   is paired with off-chain telemetry.

---

## 10. Limitations

- Local anvil chain only; no public network, no real funds or credentials.
- Reverted transactions produce no on-chain logs — by design, compensated off-chain.
- Recon module is bounded to private/loopback targets.
- The attacker is a local test key; this is a lab, not a production honeypot.

---

## 11. File map

| file | role |
|---|---|
| `src/HoneypotStage2.sol` | balance-disorder trap |
| `src/HoneypotVariantShadow.sol` | variable-shadowing trap |
| `src/DeceptionRegistry.sol` | tamper-evident event log |
| `script/DeployStage2.s.sol` | deployment |
| `web/server.py` | API, operator auth, discovery gate, tx execution |
| `web/index.html`, `web/app.js` | attacker console |
| `web/ops.html`, `web/ops.js` | observer console (trap-physics panel) |
| `web/portal.html`, `web/portal.js` | stage-1 credential lure |
| `run.sh` | one-command launcher |
| `test/` | forge test suite (26 tests) |
| `EXPLAIN.md` | short spoken explanation + Q&A |
