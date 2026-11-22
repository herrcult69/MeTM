<#
Demo Act 1: Stage 3 (Kex)'s honest RSA key exchange, against a passive/dumb relay.
Trudy sees only ciphertext here - the same "can't read, can't usefully tamper" result as
Stage 2, just now keyed by an over-the-wire exchange instead of a shared passphrase. This is
the "before" picture for Act 2, where a smarter Trudy (KexTrudy) swaps keys instead of just
relaying bytes.

Launches, in order, each in its own PowerShell window:
  1. KexBob        (listens)
  2. BareboneTrudy (dumb relay, unmodified since Stage 1 - forwards whatever bytes arrive)
  3. KexAlice      (dials through Trudy)
#>
param(
    [string]$BobIp = "127.0.0.1",
    [int]$BobPort = 9000,
    [int]$TrudyPort = 6000
)

$root = $PSScriptRoot

function Start-Act([string]$Title, [string]$Command) {
    Start-Process powershell -ArgumentList @(
        "-NoExit", "-Command",
        "`$host.UI.RawUI.WindowTitle = '$Title'; Set-Location '$root'; $Command"
    )
}

Write-Host "Demo Act 1: Kex (Stage 3) vs a passive relay - Trudy sees only ciphertext" -ForegroundColor Cyan

Start-Act "Act 1 - Bob (KexBob)" "java -cp target\classes com.herrcult69.metm.KexBob $BobPort"
Start-Sleep -Seconds 1
Start-Act "Act 1 - Trudy (BareboneTrudy, passive relay)" `
    "java -cp target\classes com.herrcult69.metm.BareboneTrudy $TrudyPort $BobIp $BobPort"
Start-Sleep -Seconds 1
Start-Act "Act 1 - Alice (KexAlice)" "java -cp target\classes com.herrcult69.metm.KexAlice $BobIp $TrudyPort"
