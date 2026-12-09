# Generates the pseudo-locale (qps-ploc) resources from the English ones: accented letters,
# brackets and about 30% extra length, so untranslated text and clipped layouts stand out.
# Run after changing Strings/en-US/Resources.resw:
#   pwsh -File build/pseudo-loc.ps1
param(
    [string]$Source = "$PSScriptRoot/../src/Passw0rd.App/Strings/en-US/Resources.resw",
    [string]$Target = "$PSScriptRoot/../src/Passw0rd.App/Strings/qps-ploc/Resources.resw"
)

$map = [System.Collections.Hashtable]::new([StringComparer]::Ordinal)
$plain = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ'
$accented = 'åƀçðéƒĝĥîĵķļɱñöþǫŕšţûṽŵẋýžÅƁÇÐÉƑĜĤÎĴĶĻṀÑÖÞǪŔŠŢÛṼŴẊÝŽ'
for ($i = 0; $i -lt $plain.Length; $i++) { $map[[string]$plain[$i]] = [string]$accented[$i] }

function Convert-Pseudo([string]$text) {
    $out = [System.Text.StringBuilder]::new()
    $inPlaceholder = $false
    foreach ($ch in $text.ToCharArray()) {
        $c = [string]$ch
        if ($c -eq '{') { $inPlaceholder = $true }
        if (-not $inPlaceholder -and $map.ContainsKey($c)) { [void]$out.Append($map[$c]) } else { [void]$out.Append($c) }
        if ($c -eq '}') { $inPlaceholder = $false }
    }
    $pad = '!' * [Math]::Max(1, [Math]::Ceiling($text.Length * 0.3))
    return "[$($out.ToString()) $pad]"
}

[xml]$doc = Get-Content -Raw -Encoding UTF8 $Source
foreach ($data in $doc.root.data) {
    $data.value = Convert-Pseudo $data.value
}
New-Item -ItemType Directory -Force (Split-Path $Target) | Out-Null
$settings = [System.Xml.XmlWriterSettings]::new()
$settings.Encoding = [System.Text.UTF8Encoding]::new($false)
$settings.Indent = $true
$writer = [System.Xml.XmlWriter]::Create($Target, $settings)
$doc.Save($writer)
$writer.Close()
Write-Output "Wrote $Target"
