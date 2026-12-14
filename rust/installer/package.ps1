<#
    package.ps1: build a ThoughtSlayer release from this source tree.

        powershell -ExecutionPolicy Bypass -File rust\installer\package.ps1

    Writes to rust\installer\out\:
        ThoughtSlayer-<version>-setup.exe     the installer (needs NSIS 3: nsis.sourceforge.io)
        ThoughtSlayer-<version>-portable.zip  the same files, no install
        SHA256SUMS.txt                        checksums for both

    It refuses to build when GeoIP .mmdb files sit in rust\data (build.rs would
    embed them, and MaxMind's GeoLite2 may not be redistributed), and it ships
    only the default files from data\, never anything a source run wrote there.
    Honors CARGO_TARGET_DIR. -NoBuild reuses the exe already built.
#>
param([string]$Makensis = "", [switch]$NoBuild)
$ErrorActionPreference = "Stop"
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$rust = (Resolve-Path (Join-Path $here "..")).Path
$repo = Split-Path -Parent $rust
$out  = Join-Path $here "out"

$m = Select-String -Path (Join-Path $rust "Cargo.toml") -Pattern '^version\s*=\s*"([^"]+)"' | Select-Object -First 1
if (-not $m) { throw "no version in Cargo.toml" }
$ver = $m.Matches[0].Groups[1].Value

$mmdb = @(Get-ChildItem (Join-Path $rust "data") -Filter *.mmdb -ErrorAction SilentlyContinue)
if ($mmdb.Count) {
    throw "GeoIP databases in rust\data ($($mmdb.Name -join ', ')) would be embedded in the exe and may not be redistributed. Build from a clean checkout."
}

# The shipped defaults must be the committed ones (a source run edits data\).
$defaults = "auto_update.json", "behavior_rules.json", "friends.json", "honeypot_config.json", "process_policies.json"
$outlines = "coastline_50m.geojson", "borders_50m.geojson", "coastline_10m.geojson"
if ((Test-Path (Join-Path $repo ".git")) -and (Get-Command git -ErrorAction SilentlyContinue)) {
    $changed = @(git -C $repo status --porcelain -- data | Where-Object { $_ -match '^\s*M' })
    if ($changed.Count) { throw "data\ defaults have local changes; restore them first:`n$($changed -join "`n")" }
}

$target = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { Join-Path $rust "target" }
if (-not $NoBuild) {
    # Rust bakes source paths into the exe for its error messages, including the
    # builder's cargo, rustup and project folders: C:\Users\<your name>\... .
    # Rewrite them so a release never carries who built it. The first flag is a
    # catch-all; later, more specific ones win.
    $cargoHome  = if ($env:CARGO_HOME)  { $env:CARGO_HOME }  else { Join-Path $env:USERPROFILE ".cargo" }
    $rustupHome = if ($env:RUSTUP_HOME) { $env:RUSTUP_HOME } else { Join-Path $env:USERPROFILE ".rustup" }
    $env:CARGO_ENCODED_RUSTFLAGS = @(
        "--remap-path-prefix=$($env:USERPROFILE)=~",
        "--remap-path-prefix=$cargoHome=cargo",
        "--remap-path-prefix=$rustupHome=rustup",
        "--remap-path-prefix=$target=target",
        "--remap-path-prefix=$repo=ThoughtSlayer"
    ) -join [char]0x1f
    Push-Location $rust
    try {
        cargo build --release --bin thoughtslayer
        if ($LASTEXITCODE) { throw "cargo build failed" }
    } finally { Pop-Location; Remove-Item Env:CARGO_ENCODED_RUSTFLAGS -ErrorAction SilentlyContinue }
}
$exe = Join-Path $target "release\thoughtslayer.exe"
if (-not (Test-Path $exe)) { throw "no $exe - build first" }

# Refuse to ship an exe that still names the builder's user folder.
$bin = [IO.File]::ReadAllBytes($exe)
$profile = $env:USERPROFILE
foreach ($enc in [Text.Encoding]::ASCII, [Text.Encoding]::Unicode) {
    if ($enc.GetString($bin).IndexOf($profile, [StringComparison]::OrdinalIgnoreCase) -ge 0) {
        throw "the exe contains your user folder ($profile) - it would leak who built it. Rebuild without -NoBuild."
    }
}

if (-not $Makensis) {
    $Makensis = @("${env:ProgramFiles(x86)}\NSIS\makensis.exe", "$env:ProgramFiles\NSIS\makensis.exe") |
        Where-Object { Test-Path $_ } | Select-Object -First 1
}
if (-not $Makensis) { throw "NSIS 3 (makensis.exe) not found: install it from nsis.sourceforge.io or pass -Makensis <path>" }

# Stage exactly what ships.
$stageRoot = Join-Path $out "stage"
$stage = Join-Path $stageRoot "ThoughtSlayer"
if (Test-Path $stageRoot) { Remove-Item -Recurse -Force $stageRoot }
New-Item -ItemType Directory -Force (Join-Path $stage "data\ne_cache"), (Join-Path $stage "licenses\egui-fonts"), (Join-Path $stage "licenses\fonts") | Out-Null
Copy-Item $exe (Join-Path $stage "thoughtslayer.exe")
foreach ($d in "README.md", "LICENSE", "PRIVACY.md", "SECURITY.md", "THIRD_PARTY_NOTICES.md") { Copy-Item (Join-Path $repo $d) $stage }
Copy-Item (Join-Path $repo "licenses\egui-fonts\*.txt") (Join-Path $stage "licenses\egui-fonts")
# The interface fonts compiled into the exe (ui/theme.rs): their OFL texts travel with it.
Copy-Item (Join-Path $rust "assets\OFL-*.txt") (Join-Path $stage "licenses\fonts")
foreach ($f in $defaults) { Copy-Item (Join-Path $repo "data\$f") (Join-Path $stage "data") }
foreach ($f in $outlines) { Copy-Item (Join-Path $repo "data\ne_cache\$f") (Join-Path $stage "data\ne_cache") }

# Portable zip (one ThoughtSlayer\ folder inside).
$zip = Join-Path $out "ThoughtSlayer-$ver-portable.zip"
if (Test-Path $zip) { Remove-Item $zip }
Add-Type -AssemblyName System.IO.Compression.FileSystem
[IO.Compression.ZipFile]::CreateFromDirectory($stage, $zip, [IO.Compression.CompressionLevel]::Optimal, $true)

# Installer.
$setup = Join-Path $out "ThoughtSlayer-$ver-setup.exe"
& $Makensis /V2 "/DVERSION=$ver" "/DSTAGE=$stage" "/DICON=$(Join-Path $rust 'assets\thoughtslayer.ico')" "/DOUTFILE=$setup" (Join-Path $here "thoughtslayer.nsi")
if ($LASTEXITCODE) { throw "makensis failed" }

# Checksums (sha256sum format: lower-case hash, two spaces, file name).
$sums = foreach ($f in $setup, $zip) {
    "{0}  {1}" -f (Get-FileHash $f -Algorithm SHA256).Hash.ToLower(), (Split-Path $f -Leaf)
}
[IO.File]::WriteAllText((Join-Path $out "SHA256SUMS.txt"), (($sums -join "`n") + "`n"))

Remove-Item -Recurse -Force $stageRoot
Get-ChildItem $out -File | ForEach-Object { "{0,-40} {1,8:N1} MB" -f $_.Name, ($_.Length / 1MB) }
Get-Content (Join-Path $out "SHA256SUMS.txt")
