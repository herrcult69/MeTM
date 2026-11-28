#!/usr/bin/env bash
set -euo pipefail

# Demo Act 1: Stage 2 (Encrypted) AES-256-CBC + HMAC-SHA256 chat (pre-shared passphrase),
# against BareboneTrudy (passive relay). Trudy sees only ciphertext.
# Launches, in order, each in its own macOS Terminal window:
#   1. EncryptedBob   (listens)
#   2. BareboneTrudy  (passive relay)
#   3. EncryptedAlice (dials through Trudy)

BOB_IP="${1:-127.0.0.1}"
BOB_PORT="${2:-9000}"
TRUDY_PORT="${3:-6000}"
ROOT="$(cd "$(dirname "$0")" && pwd)"

open_term() {
  local cmd="$1"
  osascript -e "tell application \"Terminal\" to do script \"cd '$ROOT' && $cmd\"" >/dev/null
}

echo "Demo Act 1: Encrypted (Stage 2) vs a passive relay - Trudy sees only ciphertext"
open_term "java -cp target/classes com.herrcult69.metm.EncryptedBob $BOB_PORT"
sleep 1
open_term "java -cp target/classes com.herrcult69.metm.BareboneTrudy $TRUDY_PORT $BOB_IP $BOB_PORT"
sleep 1
open_term "java -cp target/classes com.herrcult69.metm.EncryptedAlice $BOB_IP $TRUDY_PORT"
