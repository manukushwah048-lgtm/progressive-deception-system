# PDS — Progressive Deception System (cybersecurity × blockchain)

A live, zero-dependency classroom demo of **deception-based defense** backed by a
**blockchain tamper-evident audit trail**. An attacker works on their own console;
the defender watches every move — including the attempts that *fail* — on a separate
observation dashboard. Every successful attacker interaction with a honeypot is
written to an on-chain registry that cannot be quietly edited afterwards.

**Stack:** Solidity 0.8.24 · Foundry (Anvil/cast/forge) · Python stdlib server ·
vanilla JS/CSS frontend · 24 passing forge tests.

---

## The idea in one sentence

Attackers can't tell a real system from a decoy — so give them decoys, learn their
tactics from what they touch, and record the evidence immutably on-chain.

## The three surfaces (three separate pages)

| URL | Who uses it | What it is |
|-----|-------------|------------|
| `/` **NetRecon** | the **attacker** | Recon toolkit (port scan, IP sweep, subdomains, fingerprint) **plus Stage 2 & Stage 3 exploit modules** wired to the honeypot contracts with the attacker's own key. |
| `/ops` **Deception Ops** | the **observer / defender** | Live observation deck: attacker sessions, portal captures, the **Attacker strikes feed** (every tx attempt, reverts included, with revert reasons and session attribution), contract state, owner-only recovery buttons, auto-demo scenario. |
| `/portal` | the **lure** | A deliberately boring "corporate intranet" login that bait users can be sent to: fake credentials, lockout theater, decoy panels and honeytoken secrets. |

The point for the audience: **the attacker never sees the observer's world**.
Their console only shows what they can legitimately know (their wallet, their
attempts, the contracts' public state) — `/ops` is the other side of the mirror.

## The blockchain layer

- `DeceptionRegistry` — the tamper-evident log. Owner registers each trap stage;
  every registered trap writes an `AttackerInteraction(attacker, stage, selector,
  data, gas, timestamp)` event for every call it receives. Events are append-only,
  so the interaction history can't be rewritten or silently deleted afterwards.
- `HoneypotStage2` — **Balance Disorder trap**: `sweep()` checks
  `msg.value >= address(this).balance`, which the EVM makes permanently false
  (`msg.value` is added *before* the check), so the "easy drain" always reverts
  and the attacker's deposit is trapped and counted.
- `HoneypotVariantShadow` — **Variable Shadowing trap**: a public `owner` decoy
  anyone can overwrite via `claimOwnership()`, while the real owner lives in the
  private `_realOwner` slot that only `withdraw()` trusts.

## Information asymmetry (the demo's smart bit)

`/api/attacker_view` returns **only** what the attacker can legitimately see:
their address/balance, their attempt count, their trapped funds, and the
contracts' public getters. The **real owner is deliberately excluded** —
that's a talking point in itself: the defender's dashboard knows
(`shadow owner` vs `real owner` side by side), the attacker's console doesn't.

## Server API

| Route | Purpose |
|-------|---------|
| `GET /api/status` | anvil up? chain id, block, deployed contracts |
| `GET /api/state` | full live state of registry + both traps (defender view) |
| `GET /api/logs` | decoded on-chain `AttackerInteraction` / `StageRegistered` events |
| `GET /api/activity` | merged timeline: recon + portal + **tx strikes** + chain events |
| `GET /api/attacker` | attacker session intel (browser sessions, tools used) |
| `GET /api/portal_events` | bait portal events + captured credential probes |
| `GET /api/attacks` | **every tx attempt incl. reverts + deception-effectiveness stats** |
| `GET /api/attacker_view` | attacker-visible chain state (no real-owner leak) |
| `POST /api/recon` | run a recon tool (loopback/private targets only unless `PDS_ALLOW_PUBLIC=1`) |
| `POST /api/tx` | execute an attack/owner action via `cast send` (attacker or owner key) |
| `POST /api/deploy` | reset anvil + redeploy all three contracts |
| `GET /api/test` | run `forge test -vvv` |

Why reverts are logged server-side: a reverted tx leaves **no** EVM event, yet a
revert is the strongest signal a deception system can give ("the trap engaged").
`TX_LOG` records every attempt — action, session id, revert reason, tx hash —
so the observer sees the attacker even when the chain doesn't.

## Run it

```bash
./run.sh
```

It launches Anvil, deploys the registry + both traps, starts the dashboard at
`http://127.0.0.1:8080` and prints the three URLs.

Requirements: Foundry (`forge`, `anvil`, `cast`) and Python 3.
Tests: `forge test` (24 tests).

## 5-minute class demo script

1. **Open `/` in one window (attacker), `/ops` in another (you).** Side by side.
2. **Recon:** from NetRecon run *Port scan* on `127.0.0.1` → dashboard instantly
   shows the session, the tool, and that port 8545 (JSON-RPC) was found.
3. **Stage 2:** on the attacker page, fire `sweep() + 1 ETH` → their console says
   FAILED with the revert reason; your dashboard shows the strike as REVERT and
   the attempt counter on the trap increments. Then *deposit 0.5 ETH* — it
   "succeeds"; point at the dashboard: the funds are now *trapped*.
4. **Stage 3:** fire `claimOwnership()` — the attacker console proudly shows
   "you appear to be owner". Fire `withdraw()` → reverted. On `/ops`, reveal the
   real owner still in slot 0. Owner then recovers the bait with `withdraw() owner`.
5. **Portal (Stage 1):** send the class to `/portal`, let them log in with fake
   creds; the captured probes appear on the dashboard with browser metadata.
6. **Blockchain punchline:** open the *On-chain log* — every interaction they
   made is an immutable event on the chain, registered by `DeceptionRegistry`.
   Delete the server logs? The chain still has it.

## Project layout

```
src/        DeceptionRegistry.sol, HoneypotStage2.sol, HoneypotVariantShadow.sol
script/     DeployStage2.s.sol          (deploys + registers + funds the traps)
test/       24 forge tests covering all trap paths
web/        server.py (stdlib API server), recon.py (scan engine, safety-gated)
            index.html/app.js   attacker console  (NetRecon)
            ops.html/ops.js     observer console  (Deception Ops)
            portal.html/portal.js  bait portal
run.sh      one-command demo launcher
```

## Notes

- Everything targets `127.0.0.1` / private ranges by default; scanning public
  infrastructure requires explicitly setting `PDS_ALLOW_PUBLIC=1`.
- Keys are Anvil's default test keys (owner `0xf39F…2266`, attacker
  `0x7099…79C8`) — safe for classroom use only.
