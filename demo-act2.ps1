<#
Demo Act 2: Trudy's MitM on Stage 3 (Kex)'s key exchange - THE core project demo.
KexTrudy intercepts both public keys in transit and substitutes her own, ending up with two
independent session keys - one shared with Alice, one shared with Bob. Both sides log "key
exchange complete" and believe they have a secure channel; Trudy reads and can rewrite
everything. Try /replace, /drop, /toalice, /tobob from Trudy's console once all three windows
show "connected" - she's now operating on plaintext she actually decrypted.

Launches, in order, each in its own PowerShell window:
  1. KexBob    (listens)
  2. KexTrudy  (key-swapping MitM)
  3. KexAlice  (dials through Trudy)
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

Write-Host "Demo Act 2: Trudy's MitM on the key exchange - total compromise, both sides think it's secure" -ForegroundColor Red

Start-Act "Act 2 - Bob (KexBob)" "java -cp target\classes com.herrcult69.metm.KexBob $BobPort"
Start-Sleep -Seconds 1
Start-Act "Act 2 - Trudy (KexTrudy, key-swapping MitM)" `
    "java -cp target\classes com.herrcult69.metm.KexTrudy $TrudyPort $BobIp $BobPort"
Start-Sleep -Seconds 1
Start-Act "Act 2 - Alice (KexAlice)" "java -cp target\classes com.herrcult69.metm.KexAlice $BobIp $TrudyPort"
