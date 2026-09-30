<#
    build_and_sign.ps1 — dev build + test-sign for ts_wfp.sys (WFP_KERNEL_PLAN.md §6.1).

    RUN ON THE WDK VM (this is the machine with the kernel toolchain — the
    primary/air-gapped box never gets the WDK). Requires: Visual Studio + WDK
    (matching the SDK), and an ELEVATED shell. Test-signing must be ON and
    Secure Boot OFF (or the test cert UEFI-enrolled) for the driver to load.

    Usage (elevated):
        .\build_and_sign.ps1              # build + sign
        .\build_and_sign.ps1 -Install     # also sc create + sc start
        .\build_and_sign.ps1 -Uninstall   # sc stop + sc delete

    This is a convenience wrapper; the vcxproj is produced by the VS "Empty WDM
    Driver" template (see README.md). VERIFY paths on the VM.
#>
param(
    [switch]$Install,
    [switch]$Uninstall,
    [string]$Config = "Release",
    [string]$Platform = "x64",
    [string]$CertName = "ThoughtSlayer Test",
    [string]$ServiceName = "ThoughtSlayerWfp"
)

$ErrorActionPreference = "Stop"
$here   = Split-Path -Parent $MyInvocation.MyCommand.Path
$sys    = Join-Path $here "$Platform\$Config\ts_wfp.sys"

if ($Uninstall) {
    sc.exe stop   $ServiceName 2>$null
    sc.exe delete $ServiceName 2>$null
    Write-Host "Uninstalled $ServiceName."
    return
}

# 1. Build (msbuild from the VS Developer prompt / vcvars). Skipped if no vcxproj yet.
$vcxproj = Join-Path $here "ts_wfp.vcxproj"
if (Test-Path $vcxproj) {
    Write-Host "Building $Config|$Platform ..."
    msbuild $vcxproj /p:Configuration=$Config /p:Platform=$Platform /nologo /v:m
} else {
    Write-Warning "No ts_wfp.vcxproj yet — create it from the VS 'Empty WDM Driver' template (see README.md), then re-run."
    return
}
if (-not (Test-Path $sys)) { throw "Build produced no $sys" }

# 2. One-time: a self-signed code-signing cert, trusted machine-wide.
$cert = Get-ChildItem Cert:\LocalMachine\My | Where-Object { $_.Subject -eq "CN=$CertName" } | Select-Object -First 1
if (-not $cert) {
    Write-Host "Creating self-signed code-signing cert CN=$CertName ..."
    $cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject "CN=$CertName" `
            -CertStoreLocation Cert:\LocalMachine\My -KeyUsage DigitalSignature -KeySpec Signature
    $cer = Join-Path $here "ts_test.cer"
    Export-Certificate -Cert $cert -FilePath $cer | Out-Null
    Import-Certificate -FilePath $cer -CertStoreLocation Cert:\LocalMachine\Root          | Out-Null
    Import-Certificate -FilePath $cer -CertStoreLocation Cert:\LocalMachine\TrustedPublisher | Out-Null
}

# 3. Sign the driver (SHA-256).
$signtool = (Get-ChildItem "C:\Program Files (x86)\Windows Kits\10\bin" -Recurse -Filter signtool.exe |
             Where-Object { $_.FullName -match "x64" } | Select-Object -First 1).FullName
& $signtool sign /v /fd sha256 /a /s My /n $CertName $sys
& $signtool verify /v /pa $sys

# 4. Ensure test-signing is on (needs a reboot the first time; Secure Boot must be OFF).
$ts = bcdedit /enum '{current}' | Select-String testsigning
if (-not ($ts -match "Yes")) {
    Write-Warning "Test-signing is OFF. Run (elevated):  bcdedit /set testsigning on   then REBOOT."
}

# 5. Optionally install + start via the SCM (same path core/driver_service.rs uses).
if ($Install) {
    sc.exe create $ServiceName type= kernel start= demand binPath= "$sys" | Out-Null
    sc.exe start  $ServiceName
    Write-Host "Loaded $ServiceName. (Or just copy ts_wfp.sys next to thoughtslayer.exe and let the app load it.)"
}

Write-Host "Done: $sys"
