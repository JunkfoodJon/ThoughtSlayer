# Build the preview harness and put it, with a COPY of the data folder, in
# tools\preview\run\ — the capture / perf scripts launch it from there, so the
# live app's data (target\release\data) is never written by a preview.
#   powershell -File tools\preview\setup.ps1            (from rust\)
param([switch]$NoBuild)
$ErrorActionPreference = "Stop"
$dir  = Split-Path -Parent $MyInvocation.MyCommand.Path
$rust = Resolve-Path (Join-Path $dir "..\..")
$run  = Join-Path $dir "run"
if (-not $NoBuild) {
    Push-Location $rust
    try { cargo build --release --example visual_preview } finally { Pop-Location }
}
New-Item -ItemType Directory -Force $run | Out-Null
# A running preview locks the exe: close only preview processes first.
Get-Process visual_preview -ErrorAction SilentlyContinue | Stop-Process -Force
Start-Sleep -Milliseconds 500
Copy-Item (Join-Path $rust "target\release\examples\visual_preview.exe") $run -Force
$src = Join-Path $rust "target\release\data"
# A fresh checkout has no data next to the exe yet: use the repository's data\.
if (-not (Test-Path $src)) { $src = Join-Path (Split-Path $rust) "data" }
if (-not (Test-Path (Join-Path $run "data"))) {
    Copy-Item $src (Join-Path $run "data") -Recurse
    "copied data from $src"
}
"ready: $run\visual_preview.exe"
