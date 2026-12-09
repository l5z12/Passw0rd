<#
.SYNOPSIS
  Creates a self-signed code-signing certificate for local MSIX test builds.

.DESCRIPTION
  The subject must match Package.appxmanifest's Identity Publisher ("CN=Passw0rd Dev").
  The certificate is created in CurrentUser\My and exported (public part only) to
  build/sign/Passw0rd-Dev.cer. Installing an MSIX signed with it requires trusting that .cer in
  LocalMachine\TrustedPeople, which needs an elevated prompt - this script prints the command but
  never elevates on its own. Alternatively enable Developer Mode and register the loose layout.

  Release builds are signed with a real certificate in CI; never ship a dev-signed package.
#>
param([string]$Subject = "CN=Passw0rd Dev")
$ErrorActionPreference = "Stop"

$existing = Get-ChildItem Cert:\CurrentUser\My | Where-Object { $_.Subject -eq $Subject -and $_.NotAfter -gt (Get-Date) }
$cert = if ($existing) { $existing | Select-Object -First 1 } else {
    New-SelfSignedCertificate -Type Custom -Subject $Subject -KeyUsage DigitalSignature `
        -FriendlyName "Passw0rd dev signing" -CertStoreLocation Cert:\CurrentUser\My `
        -TextExtension @("2.5.29.37={text}1.3.6.1.5.5.7.3.3", "2.5.29.19={text}") `
        -KeyAlgorithm ECDSA_nistP256 -NotAfter (Get-Date).AddYears(1)
}

$cer = Join-Path $PSScriptRoot "Passw0rd-Dev.cer"
Export-Certificate -Cert $cert -FilePath $cer | Out-Null
Write-Host "Thumbprint: $($cert.Thumbprint)"
Write-Host "Public cert: $cer"
Write-Host ""
Write-Host "Sign a package:"
Write-Host "  dotnet publish src/Passw0rd.App -c Release -p:Platform=x64 -p:GenerateAppxPackageOnBuild=true ``"
Write-Host "    -p:AppxPackageSigningEnabled=true -p:PackageCertificateThumbprint=$($cert.Thumbprint)"
Write-Host ""
Write-Host "Trust it for sideloading (elevated PowerShell, once):"
Write-Host "  Import-Certificate -FilePath '$cer' -CertStoreLocation Cert:\LocalMachine\TrustedPeople"
