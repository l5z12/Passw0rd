<#
.SYNOPSIS
  Starts Passw0rd (or any exe), waits for its main window and saves a screenshot (UI smoke check).

.PARAMETER AllowCapture
  Sets PASSW0RD_ALLOW_CAPTURE=1 for the child so a Debug build does not exclude itself from capture.
  Without it the screenshot is expected to be black (capture protection working).
#>
param(
    [Parameter(Mandatory)][string]$Exe,
    [Parameter(Mandatory)][string]$Out,
    [int]$WaitSeconds = 6,
    [string]$Arguments = "",
    [switch]$AllowCapture,
    [switch]$KeepRunning
)

Add-Type -AssemblyName System.Drawing
Add-Type @"
using System;
using System.Runtime.InteropServices;
public static class P0Win32 {
    [StructLayout(LayoutKind.Sequential)] public struct RECT { public int Left, Top, Right, Bottom; }
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr hWnd, out RECT rect);
    [DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr hWnd, IntPtr hdc, uint flags);
    [DllImport("user32.dll")] public static extern bool SetProcessDpiAwarenessContext(IntPtr value);
}
"@

[P0Win32]::SetProcessDpiAwarenessContext([IntPtr]::new(-4)) | Out-Null
$previous = $env:PASSW0RD_ALLOW_CAPTURE
if ($AllowCapture) { $env:PASSW0RD_ALLOW_CAPTURE = "1" } else { Remove-Item Env:PASSW0RD_ALLOW_CAPTURE -ErrorAction SilentlyContinue }
try {
    $p = if ($Arguments) { Start-Process -FilePath $Exe -ArgumentList $Arguments -PassThru } else { Start-Process -FilePath $Exe -PassThru }
} finally {
    $env:PASSW0RD_ALLOW_CAPTURE = $previous
}
$deadline = (Get-Date).AddSeconds(30)
while ($p.MainWindowHandle -eq 0 -and (Get-Date) -lt $deadline -and -not $p.HasExited) { Start-Sleep -Milliseconds 250; $p.Refresh() }
if ($p.HasExited) { Write-Error "Process exited early with code $($p.ExitCode)"; exit 1 }
Start-Sleep -Seconds $WaitSeconds
$p.Refresh()
if ($p.HasExited) { Write-Error "Process exited with code $($p.ExitCode)"; exit 1 }

$h = $p.MainWindowHandle
$r = New-Object P0Win32+RECT
[P0Win32]::GetWindowRect($h, [ref]$r) | Out-Null
$w = $r.Right - $r.Left; $hgt = $r.Bottom - $r.Top
$bmp = New-Object System.Drawing.Bitmap $w, $hgt
$g = [System.Drawing.Graphics]::FromImage($bmp)
$hdc = $g.GetHdc()
# PW_RENDERFULLCONTENT (2) captures DirectComposition/WinUI content even if the window is occluded.
[P0Win32]::PrintWindow($h, $hdc, 2) | Out-Null
$g.ReleaseHdc($hdc); $g.Dispose()
$bmp.Save($Out, [System.Drawing.Imaging.ImageFormat]::Png); $bmp.Dispose()
Write-Host "Captured ${w}x${hgt} from pid $($p.Id) -> $Out"
if (-not $KeepRunning) { Stop-Process -Id $p.Id -Force }
