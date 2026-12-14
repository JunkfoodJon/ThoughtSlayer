param([string]$View = "dashboard", [int]$Warm = 18)
# Which module each preview thread starts in (to find what spawned them).
$dir = Split-Path -Parent $MyInvocation.MyCommand.Path
$exe = Join-Path $dir "run\visual_preview.exe"
$env:TS_PREVIEW_VIEW = $View
if (-not $env:TS_PREVIEW_X) { $env:TS_PREVIEW_X = "40" }; if (-not $env:TS_PREVIEW_Y) { $env:TS_PREVIEW_Y = "40" }; $env:TS_PREVIEW_W = "1500"; $env:TS_PREVIEW_H = "860"
$p = Start-Process -FilePath $exe -WorkingDirectory (Split-Path $exe) -PassThru
try {
    Start-Sleep -Seconds $Warm
    $p.Refresh()
    $mods = $p.Modules | ForEach-Object { [pscustomobject]@{ Name = $_.ModuleName; Base = $_.BaseAddress.ToInt64(); End = $_.BaseAddress.ToInt64() + $_.ModuleMemorySize } }
    $rows = foreach ($t in $p.Threads) {
        $a = $t.StartAddress.ToInt64()
        $m = $mods | Where-Object { $a -ge $_.Base -and $a -lt $_.End } | Select-Object -First 1
        [pscustomobject]@{ Module = if ($m) { $m.Name } else { "?" }; Offset = if ($m) { "{0:X}" -f ($a - $m.Base) } else { "{0:X}" -f $a } }
    }
    "threads: $($rows.Count)   private MB: $([int]($p.PrivateMemorySize64 / 1MB))"
    $rows | Group-Object Module, Offset | Sort-Object Count -Descending | ForEach-Object { "{0,3} x {1}" -f $_.Count, $_.Name }
} finally {
    Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
    Start-Sleep -Milliseconds 700
    foreach ($n in 'ThoughtSlayerETW-Preview', 'ThoughtSlayerETW-Preview-File') { & logman stop $n -ets *> $null }
}
