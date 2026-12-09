<#
.SYNOPSIS
  Renders the Passw0rd shield-and-keyhole logo into every MSIX visual asset size plus a multi-size .ico.
  Re-run after changing the design; output goes to src/Passw0rd.App/Assets.
#>
param([string]$OutDir = (Join-Path (Split-Path -Parent $PSScriptRoot) "src/Passw0rd.App/Assets"))

Add-Type -AssemblyName System.Drawing
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

function New-Logo([int]$w, [int]$h, [double]$scale) {
    $bmp = New-Object System.Drawing.Bitmap $w, $h, ([System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
    $g.Clear([System.Drawing.Color]::Transparent)

    $s = [Math]::Min($w, $h) * $scale
    $cx = $w / 2.0; $cy = $h / 2.0
    $top = $cy - $s * 0.48; $bottom = $cy + $s * 0.50
    $half = $s * 0.40

    # Shield: flat top with rounded shoulders, sides curving to a point.
    $shield = New-Object System.Drawing.Drawing2D.GraphicsPath
    $shield.AddLine([float]($cx - $half), [float]($top + $s * 0.08), [float]($cx - $half), [float]($cy + $s * 0.02))
    $shield.AddBezier([float]($cx - $half), [float]($cy + $s * 0.02), [float]($cx - $half), [float]($cy + $s * 0.30), [float]($cx - $s * 0.18), [float]($cy + $s * 0.42), [float]$cx, [float]$bottom)
    $shield.AddBezier([float]$cx, [float]$bottom, [float]($cx + $s * 0.18), [float]($cy + $s * 0.42), [float]($cx + $half), [float]($cy + $s * 0.30), [float]($cx + $half), [float]($cy + $s * 0.02))
    $shield.AddLine([float]($cx + $half), [float]($cy + $s * 0.02), [float]($cx + $half), [float]($top + $s * 0.08))
    $shield.AddBezier([float]($cx + $half), [float]($top + $s * 0.08), [float]($cx + $s * 0.20), [float]($top + $s * 0.06), [float]($cx + $s * 0.08), [float]$top, [float]$cx, [float]$top)
    $shield.AddBezier([float]$cx, [float]$top, [float]($cx - $s * 0.08), [float]$top, [float]($cx - $s * 0.20), [float]($top + $s * 0.06), [float]($cx - $half), [float]($top + $s * 0.08))
    $shield.CloseFigure()

    $bounds = $shield.GetBounds()
    $brush = New-Object System.Drawing.Drawing2D.LinearGradientBrush $bounds, ([System.Drawing.ColorTranslator]::FromHtml("#2F7BFF")), ([System.Drawing.ColorTranslator]::FromHtml("#163EA8")), 70.0
    $g.FillPath($brush, $shield)
    $brush.Dispose()

    # Keyhole.
    $white = New-Object System.Drawing.SolidBrush ([System.Drawing.Color]::FromArgb(255, 255, 255, 255))
    $r = $s * 0.11
    $kcy = $cy - $s * 0.06
    $g.FillEllipse($white, [float]($cx - $r), [float]($kcy - $r), [float](2 * $r), [float](2 * $r))
    $slot = New-Object System.Drawing.Drawing2D.GraphicsPath
    $slot.AddPolygon([System.Drawing.PointF[]]@(
        (New-Object System.Drawing.PointF ([float]($cx - $r * 0.45)), ([float]$kcy)),
        (New-Object System.Drawing.PointF ([float]($cx + $r * 0.45)), ([float]$kcy)),
        (New-Object System.Drawing.PointF ([float]($cx + $r * 0.75)), ([float]($kcy + $s * 0.24))),
        (New-Object System.Drawing.PointF ([float]($cx - $r * 0.75)), ([float]($kcy + $s * 0.24)))
    ))
    $g.FillPath($white, $slot)
    $white.Dispose(); $slot.Dispose(); $shield.Dispose(); $g.Dispose()
    return $bmp
}

$assets = @(
    @("Square150x150Logo.scale-200.png", 300, 300, 0.62),
    @("Square44x44Logo.scale-200.png", 88, 88, 0.86),
    @("Square44x44Logo.targetsize-24_altform-unplated.png", 24, 24, 0.95),
    @("Square44x44Logo.targetsize-48_altform-unplated.png", 48, 48, 0.95),
    @("Square44x44Logo.targetsize-256_altform-unplated.png", 256, 256, 0.95),
    @("Wide310x150Logo.scale-200.png", 620, 300, 0.62),
    @("LockScreenLogo.scale-200.png", 48, 48, 0.9),
    @("SplashScreen.scale-200.png", 1240, 600, 0.45),
    @("StoreLogo.png", 50, 50, 0.9)
)
foreach ($a in $assets) {
    $bmp = New-Logo $a[1] $a[2] $a[3]
    $bmp.Save((Join-Path $OutDir $a[0]), [System.Drawing.Imaging.ImageFormat]::Png)
    $bmp.Dispose()
}

# Multi-size ICO with PNG-compressed entries.
$sizes = 16, 24, 32, 48, 64, 128, 256
$pngs = foreach ($sz in $sizes) {
    $bmp = New-Logo $sz $sz 0.95
    $ms = New-Object System.IO.MemoryStream
    $bmp.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
    $bmp.Dispose()
    , $ms.ToArray()
}
$ico = New-Object System.IO.MemoryStream
$bw = New-Object System.IO.BinaryWriter $ico
$bw.Write([uint16]0); $bw.Write([uint16]1); $bw.Write([uint16]$sizes.Count)
$offset = 6 + 16 * $sizes.Count
for ($i = 0; $i -lt $sizes.Count; $i++) {
    $sz = $sizes[$i]; $len = $pngs[$i].Length
    $bw.Write([byte]($sz % 256)); $bw.Write([byte]($sz % 256)); $bw.Write([byte]0); $bw.Write([byte]0)
    $bw.Write([uint16]1); $bw.Write([uint16]32); $bw.Write([uint32]$len); $bw.Write([uint32]$offset)
    $offset += $len
}
foreach ($p in $pngs) { $bw.Write($p) }
$bw.Flush()
[System.IO.File]::WriteAllBytes((Join-Path $OutDir "AppIcon.ico"), $ico.ToArray())
$bw.Dispose()
Write-Host "Assets written to $OutDir"
