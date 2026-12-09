<#
.SYNOPSIS
  Runs Microsoft BinSkim against release binaries and fails on any error-level finding.

.DESCRIPTION
  Known, justified suppressions:
    BA2014 on passw0rd_core.dll and passw0rd-nmhost.exe - BinSkim treats Rust binaries as C/C++
           and asks for /GS stack cookies. Stable Rust has no stack protector; memory safety comes
           from the language (bounds checks), and unsafe code is confined to passw0rd-ffi,
           passw0rd-secmem and passw0rd-win.
  Warnings (Spectre /Qspectre, /sdl, LTCG on NativeAOT runtime objects) are reported, not fatal.
#>
param(
    [Parameter(Mandatory)][string[]]$Binaries,
    [string]$SymbolDirs = "",
    [string]$Version = "4.4.9.13",
    [string]$Sha256 = "5862F1E2A0C36439520D69C4CED69ED5BD704C705020D7F110BAA9DD46F72A2C",
    [string]$ToolDir = (Join-Path ([System.IO.Path]::GetTempPath()) "passw0rd-binskim")
)
$ErrorActionPreference = "Stop"

$exe = Join-Path $ToolDir "pkg\tools\net9.0\win-x64\BinSkim.exe"
if (-not (Test-Path $exe)) {
    New-Item -ItemType Directory -Force $ToolDir | Out-Null
    $nupkg = Join-Path $ToolDir "binskim.zip"
    Invoke-WebRequest "https://api.nuget.org/v3-flatcontainer/microsoft.codeanalysis.binskim/$Version/microsoft.codeanalysis.binskim.$Version.nupkg" -OutFile $nupkg
    if ($Sha256) {
        $actual = (Get-FileHash $nupkg -Algorithm SHA256).Hash
        if ($actual -ne $Sha256) {
            Remove-Item $nupkg -ErrorAction SilentlyContinue
            throw "BinSkim package SHA-256 mismatch: expected $Sha256, got $actual"
        }
    }
    Expand-Archive $nupkg (Join-Path $ToolDir "pkg") -Force
}

$sarif = Join-Path $ToolDir "result.sarif"
Remove-Item $sarif -ErrorAction SilentlyContinue
$argsList = @("analyze") + $Binaries + @("--output", $sarif, "--level", "Error;Warning")
if ($SymbolDirs) { $argsList += @("--local-symbol-directories", $SymbolDirs) }
& $exe @argsList | Out-Null

$results = (Get-Content $sarif -Raw | ConvertFrom-Json).runs[0].results
$suppressed = @{ "BA2014" = @("passw0rd_core.dll", "passw0rd-nmhost.exe") }
$failures = @()
foreach ($r in $results) {
    $file = Split-Path $r.locations[0].physicalLocation.artifactLocation.uri -Leaf
    # SARIF omits "level" when it is the default ("warning").
    $level = if ($r.level) { $r.level } else { "warning" }
    $line = "{0} {1} {2}" -f $level, $r.ruleId, $file
    if ($level -eq "error" -and -not ($suppressed[$r.ruleId] -contains $file)) {
        $failures += $line
        Write-Host "FAIL  $line" -ForegroundColor Red
    } else {
        Write-Host "note  $line"
    }
}
if ($failures.Count -gt 0) { Write-Error "BinSkim found $($failures.Count) unsuppressed error(s)." }
Write-Host "BinSkim: no unsuppressed errors."
