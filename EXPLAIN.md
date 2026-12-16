# Progressive Deception System — what it is, why blockchain, how to present it

One sentence: **a honeypot that leads an attacker through three increasingly
convincing traps, records everything they do, and never gives them real access.**

---

## 1. The architecture in 60 seconds

```
attacker console  /          recon — recon + "exploit" buttons
bait portal       /portal    fake corporate login (stage 1)
observer console  /ops?key=  private; 404 without the operator key

        │  every scan, every claim, every revert
        ▼
   web/server.py  ──►  anvil (local EVM, chain 31337)
        │                 └─ DeceptionRegistry   (tamper-evident event log)
        │                 └─ HoneypotStage2      (balance disorder)
        │                 └─ HoneypotVariantShadow (variable shadowing)
        ▼
   off-chain telemetry (JSON) — captures what the chain cannot: failed scans,
   password guesses, reverted calls
```

Three processes: `anvil` (the chain), `web/server.py` (orchestrator + API),
and the browser (two different front-ends, one per role).

---

## 2. The three stages

### Stage 1 — credential lure (`/portal`)
A believable intranet login. Every attempt is logged (username, password,
timestamp, session). A correct-looking password only produces a *decoy*
"unlock" event. Nothing real is ever granted. This is classic deception:
the attacker spends effort on a door that leads nowhere.

### Stage 2 — balance disorder (`HoneypotStage2.sol`)
The contract advertises:

```solidity
require(msg.value >= address(this).balance, "Honeypot: send more ETH");
```

It reads like a bug in the attacker's favour: "send at least the balance,
take everything." It is not, because of **evaluation order**. The EVM credits
`msg.value` to `address(this).balance` *before* the function body runs. If the
vault holds B and the attacker sends v, the comparison is `v >= B + v`, which is
false for every `v > 0` (and for `v = 0` while `B > 0`). The success branch is
**unreachable for everyone, including the owner**.

The real attack surface is the other path: `receive()` and `unlock()` accept ETH
and credit `trappedFunds[msg.sender]`, which only the deployer can release. So
the attacker's actual loss is the **deposit**, not the failed drain.

Watch it live: Observer console → *traps* → "live evaluation of the
guard" prints the real numbers, e.g. `1.00 ETH >= 6.00 ETH  IMPOSSIBLE`.

### Stage 3 — variable shadowing (`HoneypotVariantShadow.sol`)
Two similar identifiers, two different storage slots:

| slot | variable | visibility | read by |
|------|----------|-----------|---------|
| 0 | `_realOwner` | private, no getter | `withdraw()` |
| 1 | `owner` | public getter | `claimOwnership()`, block explorers |

`claimOwnership()` writes slot 1. `withdraw()` checks slot 0. The attacker
"takes ownership", their tooling and the explorer confirm `owner() == me`, and
`withdraw()` still reverts. They are chasing a variable that is not the one
being read. The previous version had a `getRealOwner()` getter — removed,
because it let anyone diff the two owners in one call.

---

## 3. Why blockchain — four real reasons (say these, not "because it's cool")

1. **Tamper-evident forensic record.** Every successful interaction emits
   `InteractionLogged(attacker, selector, gas, timestamp)` in
   `DeceptionRegistry`. Nobody — including the operator — can rewrite that
   history afterwards. It is the evidence exhibit you hand to a marker.
2. **The deception executes; it is not animated.** The trap is Solidity control
   flow. `sweep()` reverting is the EVM refusing, not a scripted "FAILED" label.
   Prove it outside the UI: `cast receipt <txhash>`.
3. **Asymmetry enforced by cryptography.** The attacker signs with their own
   key. There is no admin override that "just blocks them"; the trap works
   because of code and key ownership, not because a server said no.
4. **Honest limitation — this is the mark-winning sentence.** The EVM records
   what *succeeded*. A reverted transaction rolls back its own logs, so failed
   attempts leave nothing on-chain. That is exactly why the observer also needs
   off-chain telemetry. The system is strong because it combines both.

---

## 4. Attacker / observer separation (server-side, not cosmetic)

- `/ops`, `/ops.js`, `/api/state`, `/api/logs`, `/api/activity`, `/api/attacks`,
  `/api/mechanics`, `/api/test`, `/api/deploy` → **404 without the operator key**.
- Owner-only actions (`withdrawBait`, `releaseTrappedFunds`, owner `withdraw`)
  are rejected from the attacker path.
- **Targets are not shown until the attacker's own session finds the RPC port.**
  `/api/attacker_view` returns `{"deployed": false, "locked": true}` and
  `/api/tx` answers `403 target not in scope` until a port scan discovers 8545.
  The gate is in the server, not just hidden in the page.
- The attacker page never says "stage", "honeypot" or "deception": the targets
  are `TreasuryVault` and `GovernanceProxy`, and the action ids are
  `vault_sweep` / `gov_claim` etc. (the server maps them internally).

---

## 5. Demo script for the teacher (about 4 minutes)

1. **Frame it**: "This is a progressive deception system. Three stages, each one
   more convincing than the last. One console for the attacker, one for me."
2. Show `/` — note there are **no targets yet**, only a scan form.
3. Run **Port scan** on `127.0.0.1`. It finds `8545 json-rpc`. The target cards
   appear, the RPC endpoint is filled in. "The target list is real: the server
   returns nothing until this session has discovered the port."
4. Press **sweep() + 1 ETH** → REVERT `Honeypot: send more ETH`, with a real tx
   hash and block number. "That revert is a mined transaction. Check it outside
   the UI if you want."
5. Press **deposit 0.5 ETH** → success. "This is the actual loss: the deposit.
   The drain is impossible, the deposit path is real."
6. Press **claimOwnership()** → success; `owner()` shows the attacker.
   Then **withdraw()** → REVERT. "The public owner is a decoy in slot 1;
   withdraw reads slot 0."
7. Open the **observer console** (with the key) → *traps* panel: live
   comparison string, slot 0 vs slot 1, the deception table. "These numbers are
   read from the running chain."
8. Close with the honest limit: reverted txs roll back their logs, therefore
   on-chain evidence + off-chain telemetry.

**If they ask "is this real or a mock?"** — the reverts are EVM reverts; give
them a tx hash and let them run `cast receipt`. If they ask "could you steal
real money?" — no: the attacker's only real loss is their own deposit, and the
operator key is local.

---

## 6. What to say if asked about ethics / limits

- Everything runs on a local anvil chain (`127.0.0.1:8545`), no public network.
- The "attacker" is a local test key; no real credentials or funds exist.
- The recon module is bounded to private/loopback targets and refuses anything
  else — that is enforced in `web/recon.py`, not just by convention.

---

## 7. Commands

```bash
cd "/home/noone/pds-blockchain(new)"
./run.sh              # anvil + deploy + consoles; prints observer URL with key
./run.sh --no-browser
forge test            # 26 tests, stage 2 + stage 3 invariants

# observer
http://127.0.0.1:8080/ops?key=$(cat .ops_key)
# attacker
http://127.0.0.1:8080/
# bait portal
http://127.0.0.1:8080/portal
```

Proof outside the UI:

```bash
cast receipt <txhash> --rpc-url http://127.0.0.1:8545     # status 0 = reverted
cast call <shadowAddr> "owner()(address)" --rpc-url ...   # decoy slot 1
cast storage <shadowAddr> 0 --rpc-url ...                 # real owner, slot 0
```

---

## 8. File map

| file | role |
|------|------|
| `src/HoneypotStage2.sol` | balance-disorder trap |
| `src/HoneypotVariantShadow.sol` | variable-shadowing trap |
| `src/DeceptionRegistry.sol` | tamper-evident event log |
| `script/DeployStage2.s.sol` | deployment |
| `web/server.py` | API, operator auth, discovery gate, tx execution |
| `web/index.html` + `app.js` | attacker console |
| `web/ops.html` + `ops.js` | observer console (mechanics panel) |
| `web/portal.html` + `portal.js` | stage-1 credential lure |
| `run.sh` | one-command launcher |
| `test/` | 26 forge tests |
