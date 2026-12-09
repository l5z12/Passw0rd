# Assembles the browser extension for each browser family into extension/dist/<browser>:
#   pwsh -File build/extension.ps1
# Load extension/dist/chromium as an unpacked extension (chrome://extensions, edge://extensions,
# developer mode) or extension/dist/firefox/manifest.json as a temporary add-on
# (about:debugging). Then turn on Settings > Browser integration in Passw0rd.
param(
    [string]$Out = "$PSScriptRoot/../extension/dist"
)

$ErrorActionPreference = 'Stop'
$root = Resolve-Path "$PSScriptRoot/.."
$src = Join-Path $root 'extension/src'
$assets = Join-Path $root 'src/Passw0rd.App/Assets'

foreach ($browser in 'chromium', 'firefox') {
    $dir = Join-Path $Out $browser
    if (Test-Path $dir) { Remove-Item -Recurse -Force $dir }
    New-Item -ItemType Directory -Force (Join-Path $dir 'icons') | Out-Null
    Copy-Item (Join-Path $src '*') $dir -Recurse
    Copy-Item (Join-Path $root "extension/manifests/$browser.json") (Join-Path $dir 'manifest.json')
    # The side panel (sidebar in Firefox) is the popup page laid out for a full-height pane.
    $popup = Get-Content -Raw (Join-Path $dir 'popup/popup.html')
    $panel = $popup.Replace('data-surface="popup"', 'data-surface="panel"')
    [System.IO.File]::WriteAllText((Join-Path $dir 'popup/panel.html'), $panel)
    foreach ($size in 24, 48, 256) {
        Copy-Item (Join-Path $assets "Square44x44Logo.targetsize-$($size)_altform-unplated.png") (Join-Path $dir "icons/icon-$size.png")
    }
    Copy-Item (Join-Path $root 'LICENSE') $dir
    Write-Output "Wrote $dir"
}
