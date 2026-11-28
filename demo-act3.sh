#!/usr/bin/env bash
set -euo pipefail

# Demo Act 3: Stage 4 (TotalFix) CA-signed certificates block KexTrudy.
# Generates certs/ via CertAuthority if missing, then launches in order:
#   1. TotalFixBob   (listens)
#   2. KexTrudy      (attempts cert forgery, rejected)
#   3. TotalFixAlice (dials through Trudy)

BOB_IP="${1:-127.0.0.1}"
BOB_PORT="${2:-9000}"
TRUDY_PORT="${3:-6000}"
ROOT="$(cd "$(dirname "$0")" && pwd)"

if [ ! -f "$ROOT/certs/ca_public.key" ]; then
  echo "Generating certs/ via CertAuthority..."
  (cd "$ROOT" && java -cp target/classes com.herrcult69.metm.CertAuthority)
fi

open_term() {
  local cmd="$1"
  osascript -e "tell application \"Terminal\" to do script \"cd '$ROOT' && $cmd\"" >/dev/null
}

echo "Demo Act 3: TotalFix (Stage 4) vs KexTrudy - forged cert rejected"
open_term "java -cp target/classes com.herrcult69.metm.TotalFixBob $BOB_PORT"
sleep 1
open_term "java -cp target/classes com.herrcult69.metm.KexTrudy $TRUDY_PORT $BOB_IP $BOB_PORT"
sleep 1
open_term "java -cp target/classes com.herrcult69.metm.TotalFixAlice $BOB_IP $TRUDY_PORT"
