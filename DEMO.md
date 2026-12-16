# Demo runbook

Everything you need to present the project in one sitting: what to start, what to click,
what to say, and what to do when the teacher asks a hard question.

Read time: ~10 minutes. Demo time: 8-12 minutes.

---

## 0. What this project is (one sentence)

> A honeypot that leads an attacker through three increasingly convincing traps, records
> every attempt, and never gives real access.

Three layers:

| Layer | Directory | Job |
|---|---|---|
| Contracts | `src/` | The bait. Real Solidity, deployed to a local anvil chain. |
| Server | `web/server.py` | Python stdlib HTTP server. Serves the pages, proxies JSON-RPC, keeps telemetry. |
| Front-end | `web/*.html`, `web/*.js` | Three consoles: attacker, bait portal, observer. |

Two roles, two keys:

- **defender / real owner** - anvil account 0, `0xf39F...2266`. Owns every contract.
- **attacker** - anvil account 1, `0x7099...79C8`. The one you will drive in the browser.

---

## 1. Before you present

Reset the chain. The stack keeps state in memory, so a demo that already ran will show
dirty numbers in the observer.

```bash
cd "/home/noone/pds-blockchain(new)"
# if a previous run is still open in a terminal: Ctrl+C it first
./run.sh
```

`run.sh` kills leftover `anvil`/`server.py`, clears the in-memory telemetry, deploys fresh
contracts, and opens the pages. It prints:

- attacker console  `http://127.0.0.1:8080/`
- bait portal       `http://127.0.0.1:8080/portal`
- observer          `http://127.0.0.1:8080/ops?key=<random>` (also stored in `.ops_key`)

Anvil is deterministic, so a fresh deploy always lands on the same addresses:

```
Registry       0x5FbDB2315678afecb367f032d93F642f64180aa3
HoneypotStage2 0xe7f1725E7734CE288F8367e1Bb143E90bb3F0512
Variant        0xCf7Ed3AccA5a467e9e704C703E8D87F634fB0Fc9
```

Keep the Stage 2 and Stage 3 addresses handy; you need them for the `cast` proof at the end.
If a deploy ever differs, `run.sh` prints the same three lines and they are also in
`broadcast/Deploy.s.sol/31337/run-latest.json`.

Open **two browser windows**:

1. a normal window - observer (`/ops?key=...`), keep it on a second monitor if you have one;
2. an **incognito** window - attacker `/` in one tab, `/portal` in another.

Incognito matters: the attacker page is gated behind a discovery cookie. A window that
already scanned will skip the "locked" state, which is the opening beat of the demo.

Sanity check before the teacher walks in: click one vault button once. If nothing happens,
the action alias map in `web/server.py` (`ACTIONS`) is the place to look.

---

## 2. The demo, in order

### Beat 1 - framing (20 s)

Say the one-liner, then:

> Three traps, escalating. Stage 1 is a fake admin panel. Stage 2 is a contract with a
> broken balance check. Stage 3 is a contract with a variable-shadowing bug. All three are
> real Solidity running on a local chain. Nothing is animated.

### Beat 2 - the bait portal (60 s)

Switch to `/portal`.

1. Log in with a wrong user/password **three times**.
2. Point at the lockout message. *"The portal locks accounts out. That is deliberate - it
   makes the credential feel real."*
3. Log in with `admin` / `admin`.
4. You land on a decoy console with fake internal data.

Say: *"Every credential typed here is logged, including the wrong ones. That log is on the
observer screen."*

### Beat 3 - the locked attacker page (45 s)

Switch to `/` (incognito).

The target panel is empty and locked. No contract address, no endpoint, no button.

> The attacker gets nothing for free. The page will not render a target until this session
> has actually scanned for one.

Open DevTools → Network, reload, and show `/api/attacker_view`:

```json
{"deployed": false, "discovered": false, "locked": true}
```

Then try to fire a transaction straight at the API with `curl` (or just say it, if the
console is awkward to show): `/api/tx` returns **403 target not in scope: no JSON-RPC
endpoint discovered**. The gate is server-side, not a hidden `<div>`.

### Beat 4 - port scan → targets appear (60 s)

Click **scan**. The recon module is a real bounded TCP connect scan against `127.0.0.1`.
It returns, typically:

```
5432  postgres
8080  http-proxy
8545  json-rpc
```

The target cards render: a "vault" contract and a "governance" contract, each with a
balance. Total bait = 7 ETH (5 in Stage 2, 2 in Stage 3).

Say: *"The scan is what unlocks the targets. In a real engagement that is also where the
clock starts, so the server records when discovery happened."*

### Beat 5 - Stage 2: the balance disorder (90 s)

This is the centrepiece. Read the numbers off the card with the teacher.

1. Click **sweep** with `1 ETH`. It reverts with `Honeypot: send more ETH`.
2. Show the result line and the tx hash, then explain the math:

   ```solidity
   require(msg.value >= address(this).balance);
   ```

   evaluated *after* the value is credited. With balance `B` and value `v`, the check is
   `v >= B + v`, which is false for every `v > 0` while `B > 0`. So the drain path is
   unreachable - not "hard", unreachable - until the balance is exactly zero.

3. Click **deposit** with `0.5 ETH`. It succeeds.

> That is the actual loss. The attacker pays to keep playing. The failed drain is theatre;
> the deposit is the damage.

Optional, if asked "so where does the ETH go?": `receive()` and `unlock()` accept value and
hold it for the deployer. Nothing in the UI can take it back.

### Beat 6 - Stage 3: variable shadowing (90 s)

1. Click **claim ownership**. It succeeds. The card shows the attacker as owner.
2. Click **withdraw**. It reverts: `Variant: not real owner`.

Then explain the two slots:

- slot 0 `_realOwner` - private, set once in the constructor to the deployer, **no getter**;
- slot 1 `owner` - public, written by `claimOwnership()`, readable by anyone.

`claimOwnership()` writes slot 1. `withdraw()` checks slot 0. The explorer, the UI, and the
public getter all agree the attacker is the owner. The payout path reads a different storage
slot and disagrees.

```solidity
_realOwner = msg.sender;   // slot 0, constructor, defender
owner = address(0);        // slot 1, looks unowned
// claimOwnership()  -> owner = msg.sender          (slot 1)
// withdraw()        -> require(msg.sender == _realOwner)  (slot 0)
```

### Beat 7 - observer recap (45 s)

Switch to `/ops?key=...`.

- five counters: attempts, reverts, sessions, ETH held, discovery time;
- one transactions table: every action, alias, result, block, gas;
- sessions list: who connected, when, from where;
- portal table: every login attempt, including the three failures and `admin`/`admin`;
- traps panel: live numbers straight from the contracts - the comparison
  `1.00 ETH >= 6.00 ETH` with `passes: false`, slot 0 vs slot 1, and the deception table.

Say: *"The attacker never sees this page. `/ops` and every observer API return a plain 404
without the key. That separation is server-side."*

### Beat 8 - proof outside the UI (60 s)

Hand the tx hash to the teacher and run, in a separate terminal:

```bash
cast receipt <hash> --rpc-url http://127.0.0.1:8545     # status 0 = it really reverted
cast call <stage3> "owner()(address)" --rpc-url http://127.0.0.1:8545   # attacker
cast storage <stage3> 0 --rpc-url http://127.0.0.1:8545                 # defender
cast storage <stage3> 1 --rpc-url http://127.0.0.1:8545                 # attacker
forge test -vvv                                                         # 26 tests
```

The point: the revert is on-chain, the slot mismatch is on-chain, and the test suite covers
both traps.

---

## 3. Full explanation, layer by layer

### Contracts (`src/`)

- `HoneypotStage2.sol` - the balance disorder above. Holds 5 ETH.
- `HoneypotVariantShadow.sol` - the shadowing bug above. Holds 2 ETH.
- `DeceptionRegistry.sol` - records which stage a session reached, so the server can render
  progress without trusting the client.
- `test/` - Foundry tests. `forge test -vvv` is the fastest way to prove the traps are
  deterministic rather than lucky.

### Server (`web/server.py`)

Python standard library only. Responsibilities:

1. **Pages** - `/`, `/portal`, `/ops`. `/ops` requires the key from `.ops_key` (mode 600).
2. **JSON-RPC proxy** - the browser never talks to anvil directly; the server signs and
   submits with the attacker key, then returns the receipt.
3. **Action alias map** (`ACTIONS`) - friendly UI ids (`vault_sweep`, `gov_withdraw`, ...)
   map to contract calls. This is the seam to check if a button ever does nothing.
4. **Discovery gate** - `/api/tx` refuses to build a transaction until this session has run
   a scan that found the RPC endpoint. Returns 403 with a reason, not a fake success.
5. **Telemetry** - attempts, reverts, sessions, portal logins, gas, block numbers. Kept in
   memory, so `./run.sh` is also the reset button.
6. **`/api/attacker_view`** - the attacker-facing projection. It exposes `shadowOwner` and
   deliberately never serialises `realOwner`.

### Recon (`web/recon.py`)

A bounded TCP connect scan with a timeout and a hard target allow-list: non-private and
non-loopback targets are rejected unless `PDS_ALLOW_PUBLIC=1`. It is not a port-scan toy;
it is the thing that makes discovery real, and it is constrained so it cannot be pointed at
the internet by accident.

### Front-end (`web/`)

No framework, no build step. `index.html` + `app.js` for the attacker, `portal.html` +
`portal.js` for the bait, `ops.html` + `ops.js` for the observer. All state comes from the
server; the pages render, they do not decide.

---

## 4. Questions the teacher will ask

**"Why blockchain, why not a database?"**
Because a reverted transaction is evidence that survives the application. The tx hash, the
status, the gas burned, the storage slot - all of it is checkable with `cast`, outside my
code. A database row only proves my server wrote a row.

**"Reverted transactions roll back their logs. So what did you actually record?"**
Correct, and that is the honest limit. A revert discards its own event logs, which is
exactly why the system also keeps off-chain telemetry: the server records the attempt
before it submits, then records the receipt. On-chain gives non-repudiation of the
*outcome*; off-chain gives the narrative. Neither alone is enough.

**"Isn't this just a fake UI?"**
Take the tx hash and run `cast receipt`. Status 0. Then `cast storage` slot 0 and slot 1 and
compare. The UI cannot fake either.

**"What stops the attacker from reading the real owner?"**
No getter exists on `_realOwner`; it is private and only read inside `withdraw()`. The API
projection (`/api/attacker_view`) also never serialises it. The only way to learn it is to
read storage directly, which is the moment the deception is already over.

**"Could the attacker just drain Stage 2 with 0 ETH?"**
`v >= B + v` with `v = 0` is `0 >= B`, false while `B > 0`. The success branch is
unreachable until the balance is zero, and nothing in the attacker's action set can zero it.

**"Why does the observer need a key?"**
Because the whole point is asymmetry. If the observer were reachable, the attacker could
read the trap mechanics and stop. `/ops` and the observer APIs 404 without the key; the key
is generated per run and stored with mode 600.

**"What is the false-positive story?"**
The scan is bounded to loopback/private ranges, so it cannot wander. The server records the
scan target and result, so a "discovery" that found nothing does not unlock anything.

---

## 5. If something breaks

| Symptom | Cause | Fix |
|---|---|---|
| Buttons do nothing | server running old code | Ctrl+C `run.sh`, start `./run.sh` again |
| Observer shows old numbers | in-memory telemetry | restart `./run.sh` |
| Attacker page already unlocked | reused a normal window | use incognito, or clear the site cookie |
| `/ops` gives 404 | missing/incorrect `?key=` | `cat .ops_key` |
| Chain calls fail | anvil died | restart `./run.sh` |
| Port scan finds nothing | something else on 8545 | `ss -ltnp \| grep -E '8545\|8080'` |

---

## 6. Thirty-second version

Locked page → scan → targets appear → `sweep()` reverts with real balance math → `deposit`
succeeds and that is the real loss → `claimOwnership()` succeeds → `withdraw()` still
reverts because it reads a different storage slot → observer shows every attempt, the live
comparison, and both slots → `cast receipt` proves the revert outside the UI → honest limit:
reverts discard their logs, so off-chain telemetry carries the narrative.
