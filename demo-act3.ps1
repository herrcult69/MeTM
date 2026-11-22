<#
Demo Act 3: Stage 4 (TotalFix) - CA certificates close the gap Act 2 exploited.
The same KexTrudy from Act 2, pointed at TotalFixBob/TotalFixAlice instead. She peeks the
first handshake line, sees "CERT:" instead of "PUBKEY:", forges a certificate claiming to be
"Bob" (signed with a key she just generated - she has no CA private key to sign it with for
real), and sends it. Alice's window should show:
    *** CERT CHECK FAILED *** peer's certificate for "Bob" does not verify against the CA
    aborting - refusing to continue without a certificate we can verify
and Trudy's window confirms the attack was blocked. This is the payoff: the identical
substitution technique that fully compromised Act 2 is rejected before either side ever
agrees on a key.

Generates certs/ via CertAuthority first if it doesn't already exist, then launches, in
order, each in its own PowerShell window:
  1. TotalFixBob   (listens)
  2. KexTrudy      (same attacker as Act 2 - now blocked)
  3. TotalFixAlice (dials through Trudy)
#>
param(
    [string]$BobIp = "127.0.0.1",
    [int]$BobPort = 9000,
    [int]$TrudyPort = 6000,
    [string]$CertDir = "certs"
)

$root = $PSScriptRoot
$certDirFull = Join-Path $root $CertDir

if (-not (Test-Path (Join-Path $certDirFull "ca_public.key"))) {
    Write-Host "No certs found in $certDirFull - generating with CertAuthority..." -ForegroundColor Yellow
    Push-Location $root
    java -cp target\classes com.herrcult69.metm.CertAuthority $CertDir
    Pop-Location
}

function Start-Act([string]$Title, [string]$Command) {
    Start-Process powershell -ArgumentList @(
        "-NoExit", "-Command",
        "`$host.UI.RawUI.WindowTitle = '$Title'; Set-Location '$root'; $Command"
    )
}

Write-Host "Demo Act 3: TotalFix (Stage 4) - CA certificates block Trudy's key swap" -ForegroundColor Green

Start-Act "Act 3 - Bob (TotalFixBob)" "java -cp target\classes com.herrcult69.metm.TotalFixBob $BobPort $CertDir"
Start-Sleep -Seconds 1
Start-Act "Act 3 - Trudy (KexTrudy, attack blocked)" `
    "java -cp target\classes com.herrcult69.metm.KexTrudy $TrudyPort $BobIp $BobPort"
Start-Sleep -Seconds 1
Start-Act "Act 3 - Alice (TotalFixAlice)" `
    "java -cp target\classes com.herrcult69.metm.TotalFixAlice $BobIp $TrudyPort $CertDir"
