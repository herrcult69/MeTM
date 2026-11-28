#!/usr/bin/env bash
set -euo pipefail

# Demo Act 0: Stage 1 (Barebone) plaintext chat through BareboneTrudy.
# Launches, in order, each in its own macOS Terminal window:
#   1. BareboneBob   (listens)
#   2. BareboneTrudy (dumb relay)
#   3. BareboneAlice (dials through Trudy)

BOB_IP="${1:-127.0.0.1}"
BOB_PORT="${2:-9000}"
TRUDY_PORT="${3:-6000}"
ROOT="$(cd "$(dirname "$0")" && pwd)"

open_term() {
  local cmd="$1"
  osascript -e "tell application \"Terminal\" to do script \"cd '$ROOT' && $cmd\"" >/dev/null
}

echo "Demo Act 0: Barebone (Stage 1) plaintext chat via BareboneTrudy"
open_term "java -cp target/classes com.herrcult69.metm.BareboneBob $BOB_PORT"
sleep 1
open_term "java -cp target/classes com.herrcult69.metm.BareboneTrudy $TRUDY_PORT $BOB_IP $BOB_PORT"
sleep 1
open_term "java -cp target/classes com.herrcult69.metm.BareboneAlice $BOB_IP $TRUDY_PORT"
