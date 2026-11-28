<#
Demo Act 1: Stage 2 (Encrypted)'s AES-256-CBC + HMAC-SHA256 chat (pre-shared passphrase),
against a passive/dumb relay. Trudy sees only ciphertext and cannot read or usefully tamper
with messages. This sets up Act 2, where key exchange over the wire (Kex) is introduced and
attacked by KexTrudy.

Launches, in order, each in its own PowerShell window:
  1. EncryptedBob   (listens)
  2. BareboneTrudy  (dumb relay, unmodified since Stage 1 - forwards whatever bytes arrive)
  3. EncryptedAlice (dials through Trudy)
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

Write-Host "Demo Act 1: Encrypted (Stage 2) vs a passive relay - Trudy sees only ciphertext" -ForegroundColor Cyan

Start-Act "Act 1 - Bob (EncryptedBob)" "java -cp target\classes com.herrcult69.metm.EncryptedBob $BobPort"
Start-Sleep -Seconds 1
Start-Act "Act 1 - Trudy (BareboneTrudy, passive relay)" `
    "java -cp target\classes com.herrcult69.metm.BareboneTrudy $TrudyPort $BobIp $BobPort"
Start-Sleep -Seconds 1
Start-Act "Act 1 - Alice (EncryptedAlice)" "java -cp target\classes com.herrcult69.metm.EncryptedAlice $BobIp $TrudyPort"
