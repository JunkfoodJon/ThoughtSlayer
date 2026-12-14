param(
    [string[]]$Views = @("dashboard", "monitor", "map", "monitor:graph", "actions", "guide"),
    [int]$Warm = 14,
    [int]$Window = 20,
    [string]$Out = "perf.txt",
    [switch]$Frames
)
# Idle cost per view: CPU (% of one core) and memory of the preview harness
# after a warm-up, with no input. Never runs two previews at once. Each
# view's stderr goes to perf_<n>.err (with -Frames: the [perf] frame log).
$ErrorActionPreference = "Continue"
$dir = Split-Path -Parent $MyInvocation.MyCommand.Path
$exe = Join-Path $dir "run\visual_preview.exe"
$lines = @()
$n = 0
foreach ($v in $Views) {
    $n++
    $env:TS_PREVIEW_VIEW = $v
    if (-not $env:TS_PREVIEW_X) { $env:TS_PREVIEW_X = "40" }; if (-not $env:TS_PREVIEW_Y) { $env:TS_PREVIEW_Y = "40" }; $env:TS_PREVIEW_W = "1500"; $env:TS_PREVIEW_H = "860"
    if ($Frames) { $env:TS_PERF = "1" } else { Remove-Item Env:TS_PERF -ErrorAction SilentlyContinue }
    $err = Join-Path $dir ("perf_{0}.err" -f $n)
    $p = $null
    try {
        $p = Start-Process -FilePath $exe -WorkingDirectory (Split-Path $exe) -PassThru `
            -RedirectStandardError $err -RedirectStandardOutput (Join-Path $dir ("perf_{0}.out" -f $n))
        Start-Sleep -Seconds $Warm
        $p.Refresh()
        if ($p.HasExited) { $lines += ("{0,-16} EXITED early (code {1}) - see {2}" -f $v, $p.ExitCode, $err); $lines[-1]; continue }
        $c0 = $p.TotalProcessorTime.TotalSeconds; $t0 = Get-Date
        Start-Sleep -Seconds $Window
        $p.Refresh()
        if ($p.HasExited) { $lines += ("{0,-16} EXITED during the window (code {1})" -f $v, $p.ExitCode); $lines[-1]; continue }
        $c1 = $p.TotalProcessorTime.TotalSeconds; $t1 = Get-Date
        $cpu = 100.0 * ($c1 - $c0) / ($t1 - $t0).TotalSeconds
        $line = "{0,-16} cpu {1,6:N1}% of a core   ws {2,6:N0} MB   private {3,6:N0} MB   threads {4}" -f $v, $cpu,
            ($p.WorkingSet64 / 1MB), ($p.PrivateMemorySize64 / 1MB), $p.Threads.Count
        $lines += $line
        $line
    } catch {
        $lines += ("{0,-16} ERROR {1}" -f $v, $_.Exception.Message); $lines[-1]
    } finally {
        # The actions:freeze hook pauses a ping child; a force-kill can't thaw
        # it, so end that child (only the preview's own) first.
        if ($p) {
            Get-CimInstance Win32_Process -Filter "ParentProcessId=$($p.Id) AND Name='PING.EXE'" -ErrorAction SilentlyContinue |
                ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
        }
        if ($p -and -not $p.HasExited) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue }
        Start-Sleep -Milliseconds 700
        foreach ($n in 'ThoughtSlayerETW-Preview', 'ThoughtSlayerETW-Preview-File') { & logman stop $n -ets *> $null }
        Start-Sleep -Seconds 3
    }
}
$lines | Set-Content (Join-Path $dir $Out)
