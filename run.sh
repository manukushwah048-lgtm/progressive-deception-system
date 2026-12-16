#!/usr/bin/env bash
# honeypot lab - one-command launcher.
# Starts a fresh anvil chain, deploys both traps, serves the web consoles
# (attacker, operator, bait portal) and opens the operator view.
#
#   ./run.sh            start everything (attacker console at :8080/,
#                       ops dashboard at :8080/ops, bait portal at :8080/portal)
#   ./run.sh --no-browser   start without opening the browser
#   Ctrl+C               stops anvil and the dashboard server

set -euo pipefail
cd "$(dirname "$0")"

# foundryup installs to ~/.foundry/bin — make sure it is on PATH
if ! command -v anvil >/dev/null 2>&1 || ! command -v forge >/dev/null 2>&1; then
  export PATH="$HOME/.foundry/bin:$PATH"
fi

RPC="http://127.0.0.1:8545"
PORT="${PDS_PORT:-8080}"
PK="0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
OPEN_BROWSER=1
[[ "${1:-}" == "--no-browser" ]] && OPEN_BROWSER=0

ANVIL_PID=""
SERVER_PID=""

cleanup() {
  [[ -n "$SERVER_PID" ]] && kill "$SERVER_PID" 2>/dev/null || true
  [[ -n "$ANVIL_PID" ]] && kill "$ANVIL_PID" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

echo "[pds] stopping any old anvil on :8545"
pkill -x anvil 2>/dev/null || true
pkill -f "web/server.py" 2>/dev/null || true
sleep 1

echo "[pds] starting anvil (chain 31337)"
anvil --port 8545 --block-time 1 > /tmp/pds-anvil.log 2>&1 &
ANVIL_PID=$!
sleep 2

if ! curl -s -X POST -H "Content-Type: application/json" \
     --data '{"jsonrpc":"2.0","method":"eth_blockNumber","params":[],"id":1}' \
     "$RPC" > /dev/null; then
  echo "[pds] ERROR: anvil did not come up — check /tmp/pds-anvil.log" >&2
  exit 1
fi

echo "[pds] deploying registry + stage 2 + stage 3"
PRIVATE_KEY="$PK" forge script script/DeployStage2.s.sol --rpc-url "$RPC" --broadcast > /tmp/pds-deploy.log 2>&1
if ! grep -q "ONCHAIN EXECUTION COMPLETE" /tmp/pds-deploy.log; then
  echo "[pds] ERROR: forge script failed — tail of /tmp/pds-deploy.log:" >&2
  tail -20 /tmp/pds-deploy.log >&2
  exit 1
fi
grep -E "Registry|Honeypot|Variant" /tmp/pds-deploy.log | head -6

# an .ops_key left behind by another user would be unreadable here
test -r .ops_key || rm -f .ops_key 2>/dev/null || true

echo "[pds] starting dashboard server on :$PORT"
python3 web/server.py --port "$PORT" > /tmp/pds-web.log 2>&1 &
SERVER_PID=$!
sleep 1

OPS_KEY="${PDS_OPS_KEY:-}"
if [[ -z "$OPS_KEY" ]]; then
  OPS_KEY="$(cat .ops_key 2>/dev/null || true)"
fi
[[ -z "$OPS_KEY" ]] && OPS_KEY="$(grep -o 'key=[0-9a-f]*' /tmp/pds-web.log | head -1 | cut -d= -f2)"
[[ -z "$OPS_KEY" ]] && OPS_KEY="(see /tmp/pds-web.log)"

echo ""
echo "=============================================================="
echo "  attacker console (recon)    ->  http://127.0.0.1:$PORT/"
echo "  bait portal (victim lure)   ->  http://127.0.0.1:$PORT/portal"
echo "  anvil RPC                   ->  $RPC"
echo ""
echo "  OPERATOR VIEW (private)     ->  http://127.0.0.1:$PORT/ops?key=$OPS_KEY"
echo "  operator key file           ->  $(pwd)/.ops_key  (mode 600)"
echo ""
echo "  Do not open the operator URL in front of the 'attacker'."
echo "  Without the key /ops returns 404, exactly like a missing page."
echo "  press Ctrl+C to stop everything"
echo "=============================================================="
echo ""

if [[ "$OPEN_BROWSER" == "1" ]]; then
  xdg-open "http://127.0.0.1:$PORT/ops?key=$OPS_KEY" 2>/dev/null || true
fi

wait "$ANVIL_PID" "$SERVER_PID"






