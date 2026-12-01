#!/usr/bin/env pwsh
# Alice — the honest initiator, run on the Windows host.
#   ./alice.ps1 act0 | act1 | act2 | act3
# Reads demo.conf for Bob's address; Alice always dials Bob directly (never Trudy,
# never port 6000). On the demo LAN, Trudy inserts herself via ARP spoofing + an
# iptables REDIRECT — nothing on Alice's side has to know she is there.
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('act0', 'act1', 'act2', 'act3')]
    [string]$Act
)
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot

$cfg = @{ BOB_IP = '127.0.0.1'; BOB_PORT = '9000'; CERT_DIR = 'certs'; PASSPHRASE = 'correct horse battery staple' }
$conf = Join-Path $root 'demo.conf'
if (Test-Path $conf) {
    foreach ($line in Get-Content $conf) {
        $t = $line.Trim()
        if ($t -and -not $t.StartsWith('#') -and $t.Contains('=')) {
            $k, $v = $t.Split('=', 2)
            $cfg[$k.Trim()] = $v.Trim().Trim('"')
        }
    }
}

$cp = Join-Path $root 'target\classes'
if (-not (Test-Path $cp)) {
    Write-Error "target\classes not found - build first:  mvn -B -q clean package"
}

# Run from the repo root so a relative CERT_DIR (e.g. "certs") resolves there, not against
# whatever directory the presenter happened to launch from. Matches the bash wrappers' `cd`.
Set-Location $root

$bob = $cfg.BOB_IP
$port = $cfg.BOB_PORT
Write-Host "Alice ($Act) -> Bob at ${bob}:${port}" -ForegroundColor Cyan
switch ($Act) {
    'act0' { java -cp $cp com.herrcult69.metm.BareboneAlice  $bob $port }
    'act1' { java -cp $cp com.herrcult69.metm.EncryptedAlice $bob $port $cfg.PASSPHRASE }
    'act2' { java -cp $cp com.herrcult69.metm.KexAlice       $bob $port }
    'act3' { java -cp $cp com.herrcult69.metm.TotalFixAlice  $bob $port $cfg.CERT_DIR }
}
