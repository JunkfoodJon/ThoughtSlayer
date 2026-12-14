param(
    [string]$View = "dashboard",
    [string]$Out = "shot.png",
    [int]$WaitSec = 20,
    [int]$W = 1500,
    [int]$H = 860
)
# Screenshot one view of the preview harness (see README.md). Opens it at
# TS_PREVIEW_X/Y (default 40, 40), captures the window, closes it.
$ErrorActionPreference = "Stop"
$dir = Split-Path -Parent $MyInvocation.MyCommand.Path
$exe = Join-Path $dir "run\visual_preview.exe"

Add-Type -AssemblyName System.Drawing
Add-Type @"
using System;
using System.Runtime.InteropServices;
public static class CapB2 {
  [DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr h, IntPtr dc, uint flags);
  [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
  [StructLayout(LayoutKind.Sequential)] public struct RECT { public int L, T, R, B; }
}
"@

$env:TS_PREVIEW_VIEW = $View
if (-not $env:TS_PREVIEW_X) { $env:TS_PREVIEW_X = "40" }; if (-not $env:TS_PREVIEW_Y) { $env:TS_PREVIEW_Y = "40" };
$env:TS_PREVIEW_W = "$W"
$env:TS_PREVIEW_H = "$H"
$p = Start-Process -FilePath $exe -WorkingDirectory (Split-Path $exe) -PassThru
try {
    Start-Sleep -Seconds $WaitSec
    $p.Refresh()
    $h = $p.MainWindowHandle
    if ($h -eq [IntPtr]::Zero) { throw "no main window" }
    $r = New-Object CapB2+RECT
    [void][CapB2]::GetWindowRect($h, [ref]$r)
    $w = $r.R - $r.L; $ht = $r.B - $r.T
    $bmp = New-Object System.Drawing.Bitmap $w, $ht
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $dc = $g.GetHdc()
    [void][CapB2]::PrintWindow($h, $dc, 2)
    $g.ReleaseHdc($dc); $g.Dispose()
    $bmp.Save((Join-Path $dir $Out), [System.Drawing.Imaging.ImageFormat]::Png)
    $bmp.Dispose()
    "saved $Out ${w}x${ht} at ($($r.L),$($r.T)); pid $($p.Id)"
} finally {
    # The actions:freeze hook pauses a ping child of the preview; a force-kill
    # can't thaw it, so end that child (only the preview's own) first.
    Get-CimInstance Win32_Process -Filter "ParentProcessId=$($p.Id) AND Name='PING.EXE'" -ErrorAction SilentlyContinue |
        ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
    Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
    # A force-killed preview can't stop its ETW sessions. Stop ONLY the
    # preview's own two (network, file); the live app's "ThoughtSlayerETW" is never touched.
    Start-Sleep -Milliseconds 500
    foreach ($n in 'ThoughtSlayerETW-Preview', 'ThoughtSlayerETW-Preview-File') { logman stop $n -ets 2>&1 | Out-Null }
}
