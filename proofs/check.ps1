#Requires -Version 7.0
# Fuaran.Policy — the proof leg. Adapted from the kit template and configured at the three
# declarations below; nothing of the kit itself is copied into this repository.
#
# `proofs/proofs-kit.json` names the pinned release asset (`kit`, `asset`, `url`, `sha256`, `leg`),
# and the lower half of this script downloads it into `proofs/.kit/` (or reads `-KitAsset` /
# `FUARAN_PROOFS_KIT_ASSET` for offline verification), verifies its SHA-256 digest before unpacking,
# and delegates verification to `kit/check-proof-leg.ps1`.
[CmdletBinding()]
param(
    [switch] $Extract,
    [switch] $SkipOracleHost,
    [switch] $Strict,
    [string] $CacheDir,
    [int]    $Runs = 1,
    [string] $KitAsset
)

$ErrorActionPreference = 'Stop'

# ---- the roster: modules.json ---------------------------------------------------------------------
$roster = @((Get-Content (Join-Path $PSScriptRoot 'modules.json') -Raw | ConvertFrom-Json).modules)
$kinds = @('extracted', 'proofOnly', 'generated', 'shared')
$misdeclared = @($roster | Where-Object { $kinds -notcontains $_.kind -or $null -eq $_.opens } | ForEach-Object { $_.module })
if ($roster.Count -eq 0 -or $misdeclared.Count -gt 0) {
    Write-Host "==== proofs: modules.json is not a roster: no module, or $($misdeclared -join ', ') declare(s) no kind among $($kinds -join ', ') or no opens list" -ForegroundColor Red
    exit 2
}
$modules = @($roster | ForEach-Object { $_.module })
$proofOnly = @($roster | Where-Object { $_.kind -in 'proofOnly', 'generated' } | ForEach-Object { $_.module })

# ---- DECLARATION 1: the host families --------------------------------------------------------------
$hostFilters = @()

# ---- DECLARATION 2: where the host lives ---------------------------------------------------------
$hostProject = 'tests/Fuaran.Policy.Tests'
$hostProjectFile = 'tests/Fuaran.Policy.Tests/Fuaran.Policy.Tests.fsproj'

# ---- DECLARATION 3: the Fable side -----------------------------------------------------------------
$fableOracle = $null

# ---- nothing below here is per-repository ----------------------------------------------------------

$kitPinFile = Join-Path $PSScriptRoot 'proofs-kit.json'
$kitPin = if (Test-Path $kitPinFile) { Get-Content $kitPinFile -Raw | ConvertFrom-Json } else { $null }
if ($null -eq $kitPin -or $kitPin.kind -ne 'proofsKitPin' -or -not $kitPin.asset -or -not $kitPin.url -or $kitPin.sha256 -notmatch '^[0-9a-f]{64}$') {
    Write-Host "==== proofs: $kitPinFile is not a kit pin (kind proofsKitPin, kit, asset, url, a 64-hex sha256)" -ForegroundColor Red
    exit 2
}
$kitLeg = if ($null -eq $kitPin.PSObject.Properties['leg']) { 'legacy' } else { [string]$kitPin.leg }
$legPin = @{ legacy = 'fstar-pin.json'; custard = 'fstar-pin-custard.json' }[$kitLeg]
if (-not $legPin) {
    Write-Host "==== proofs: $kitPinFile names leg '$kitLeg'; the kit runs 'legacy' (or no leg field) and 'custard'" -ForegroundColor Red
    exit 2
}
$kitRoot = Join-Path $PSScriptRoot '.kit'
New-Item -ItemType Directory -Force $kitRoot | Out-Null
$archive = Join-Path $kitRoot $kitPin.asset
if (-not $KitAsset) { $KitAsset = $env:FUARAN_PROOFS_KIT_ASSET }
if ($KitAsset) {
    $kitSource = [System.IO.Path]::GetFullPath($KitAsset)
    Copy-Item $kitSource $archive -Force
}
else {
    $kitSource = $kitPin.url
    $held = (Test-Path $archive) -and (Get-FileHash $archive -Algorithm SHA256).Hash.ToLowerInvariant() -eq $kitPin.sha256
    if (-not $held) { Invoke-WebRequest -Uri $kitPin.url -OutFile $archive -UseBasicParsing }
}
$kitSha = (Get-FileHash $archive -Algorithm SHA256).Hash.ToLowerInvariant()
if ($kitSha -ne $kitPin.sha256) {
    Remove-Item $archive -Force
    Write-Host "==== proofs: REFUSED the kit asset from $kitSource — its sha256 is $kitSha, the pin ($kitPinFile) is $($kitPin.sha256). Nothing ran." -ForegroundColor Red
    exit 2
}
foreach ($stale in @(Get-ChildItem $kitRoot -Directory -Filter 'run-*' -ErrorAction SilentlyContinue)) {
    $stalePid = 0
    if ([int]::TryParse($stale.Name.Substring(4), [ref] $stalePid) -and $stalePid -ne $PID -and -not (Get-Process -Id $stalePid -ErrorAction SilentlyContinue)) {
        Remove-Item $stale.FullName -Recurse -Force -ErrorAction SilentlyContinue
    }
}
$kit = Join-Path $kitRoot "run-$PID"
if (Test-Path $kit) { Remove-Item $kit -Recurse -Force }
New-Item -ItemType Directory -Force $kit | Out-Null
[System.Formats.Tar.TarFile]::ExtractToDirectory($archive, $kit, $false)
Write-Host "==== proofs: kit $($kitPin.kit) ($($kitPin.asset), sha256 $kitSha) from $kitSource" -ForegroundColor Cyan
$env:FUARAN_PROOFS_KIT_DIR = $kit

$legArgs = @{
    Modules         = $modules
    ProofOnly       = $proofOnly
    ProofsDir       = $PSScriptRoot
    HostProject     = $hostProject
    HostProjectFile = $hostProjectFile
    HostFilters     = $hostFilters
    Runs            = $Runs
    PinFile         = Join-Path $kit $legPin
    ModelDirs       = @(Join-Path $kit 'models')
}
if ($kitLeg -eq 'legacy') { $legArgs.FloorDir = Join-Path $kit 'oracle' }
elseif ($fableOracle) { $legArgs.FableOracle = Join-Path (Split-Path $PSScriptRoot -Parent) $fableOracle }
if ($Extract) { $legArgs.Extract = $true }
if ($SkipOracleHost) { $legArgs.SkipOracleHost = $true }
if ($Strict) { $legArgs.Strict = $true }
if ($CacheDir) { $legArgs.CacheDir = $CacheDir }
New-Item -ItemType Directory -Force (Join-Path $PSScriptRoot 'obj') | Out-Null
$legArgs.SummaryFile = Join-Path $PSScriptRoot 'obj/last-run.json'

& (Join-Path $kit 'kit/check-proof-leg.ps1') @legArgs
if ($LASTEXITCODE -ne 0) { Remove-Item $kit -Recurse -Force -ErrorAction SilentlyContinue; exit $LASTEXITCODE }

& (Join-Path $kit 'kit/check-proof-leg.tests.ps1') -ProofsDir $PSScriptRoot -PinFile (Join-Path $kit $legPin)
$testsExit = $LASTEXITCODE
Remove-Item $kit -Recurse -Force -ErrorAction SilentlyContinue
exit $testsExit
