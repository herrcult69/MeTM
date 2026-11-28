#!/usr/bin/env bash
set -euo pipefail

# Demo Act 2: Stage 3 (Kex) RSA key exchange attacked by KexTrudy (active MitM).
# Launches, in order, each in its own macOS Terminal window:
#   1. KexBob   (listens)
#   2. KexTrudy (key-swapping MitM)
#   3. KexAlice (dials through Trudy)

BOB_IP="${1:-127.0.0.1}"
BOB_PORT="${2:-9000}"
TRUDY_PORT="${3:-6000}"
ROOT="$(cd "$(dirname "$0")" && pwd)"

open_term() {
  local cmd="$1"
  osascript -e "tell application \"Terminal\" to do script \"cd '$ROOT' && $cmd\"" >/dev/null
}

echo "Demo Act 2: Kex (Stage 3) vs KexTrudy - active MitM succeeds"
open_term "java -cp target/classes com.herrcult69.metm.KexBob $BOB_PORT"
sleep 1
open_term "java -cp target/classes com.herrcult69.metm.KexTrudy $TRUDY_PORT $BOB_IP $BOB_PORT"
sleep 1
open_term "java -cp target/classes com.herrcult69.metm.KexAlice $BOB_IP $TRUDY_PORT"
