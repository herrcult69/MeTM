<#
Demo Act 0 (rehearsal fallback): Stage 1 (Barebone) - plain TCP, no crypto, no identity check.
This is a LOCAL, loopback-only stand-in for the real demo: the actual Act 0 is the multi-
machine ARP-spoof + iptables redirect walkthrough in README.md sections 2.1-2.2, which
demonstrates a genuine Layer 2 attack across physical machines/VMs. Use this script only to
rehearse the chat/relay mechanics quickly without network/VM setup - it proves nothing about
ARP spoofing, since Trudy here is just a local relay Alice dials directly, not an attacker
redirecting traffic meant for someone else.

Launches, in order, each in its own PowerShell window:
  1. BareboneBob    (listens)
  2. BareboneTrudy  (dumb relay)
  3. BareboneAlice  (dials through Trudy)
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

Write-Host "Demo Act 0 (rehearsal only): Barebone chat through a local relay - no crypto, no real ARP spoof" -ForegroundColor Yellow
Write-Host "For the real Act 0 (multi-machine ARP spoof), use README.md sections 2.1-2.2 instead." -ForegroundColor Yellow

Start-Act "Act 0 - Bob (BareboneBob)" "java -cp target\classes com.herrcult69.metm.BareboneBob $BobPort"
Start-Sleep -Seconds 1
Start-Act "Act 0 - Trudy (BareboneTrudy, relay)" `
    "java -cp target\classes com.herrcult69.metm.BareboneTrudy $TrudyPort $BobIp $BobPort"
Start-Sleep -Seconds 1
Start-Act "Act 0 - Alice (BareboneAlice)" "java -cp target\classes com.herrcult69.metm.BareboneAlice $BobIp $TrudyPort"
