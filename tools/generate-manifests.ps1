# Regenerates, or checks, everything that must agree with the code. See generate-manifests.sh.
#   tools\generate-manifests.ps1           write the files
#   tools\generate-manifests.ps1 check     fail if a file is stale or a check fails
param([ValidateSet('generate', 'check')][string]$Mode = 'generate')
$ErrorActionPreference = 'Stop'
Set-Location (Join-Path $PSScriptRoot '..')
dotnet tool restore
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
dotnet build GCPCAS -c Release --nologo "-p:AnycaManifest=$Mode"
exit $LASTEXITCODE
