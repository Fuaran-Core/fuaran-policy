#Requires -Version 7.0
<#
.SYNOPSIS
    Check the Fuaran.Policy repository: tools, publication boundary, formatting, build, package & Expecto suite on .NET,
    and the shared corpus & evaluator suite under Fable / Node.
#>
[CmdletBinding()]
param(
    [string] $Lane = 'full',
    [switch] $SkipBoundary,
    [switch] $SkipFormat,
    [switch] $SkipBuild,
    [switch] $SkipTests,
    [switch] $SkipFable
)

$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)

function Write-Stage([string] $Name) { Write-Host "`n=== $Name (lane: $Lane) ===" -ForegroundColor Cyan }
$skipped = [System.Collections.Generic.List[string]]::new()
function Write-Skip([string] $Name, [string] $Why) {
    $skipped.Add($Name)
    Write-Host "`n=== ${Name}: SKIPPED ($Why) ===" -ForegroundColor Yellow
}

function Stop-OnFailure([string] $Name) {
    if ($global:LASTEXITCODE -ne 0) {
        Write-Host "FAIL - $Name (exit $global:LASTEXITCODE)" -ForegroundColor Red
        exit $global:LASTEXITCODE
    }
    Write-Host "PASS - $Name" -ForegroundColor Green
}

# 1. tools
Write-Stage 'tools'
$global:LASTEXITCODE = 0
dotnet tool restore
Stop-OnFailure 'tools'

# 2. boundary
if ($SkipBoundary) {
    Write-Skip 'boundary' '-SkipBoundary'
}
else {
    Write-Stage 'boundary'
    $global:LASTEXITCODE = 0
    & (Join-Path $PSScriptRoot 'gates/check-publication-boundary.ps1')
    Stop-OnFailure 'boundary'
}

# 3. format
if ($SkipFormat) {
    Write-Skip 'format' '-SkipFormat'
}
else {
    Write-Stage 'format'
    $global:LASTEXITCODE = 0
    dotnet fantomas --check src tests
    Stop-OnFailure 'format'
}

# 4. build
if ($SkipBuild) {
    Write-Skip 'build' '-SkipBuild'
}
else {
    Write-Stage 'build'
    $global:LASTEXITCODE = 0
    dotnet build Fuaran.Policy.slnx --nologo -c Debug -m:1 -nr:false -p:UseSharedCompilation=false
    Stop-OnFailure 'build'
}

# 5. tests (.NET pack + Expecto suite)
if ($SkipTests) {
    Write-Skip 'tests' '-SkipTests'
}
else {
    Write-Stage 'tests'
    $packOut = Join-Path 'artifacts' 'pack'
    if (Test-Path -LiteralPath $packOut) { Remove-Item -LiteralPath $packOut -Recurse -Force }
    $global:LASTEXITCODE = 0
    $project = Join-Path 'src' 'Fuaran.Policy' 'Fuaran.Policy.fsproj'
    if ($SkipBuild) {
        dotnet pack $project -c Debug -o $packOut --nologo -m:1 -nr:false -p:UseSharedCompilation=false
    }
    else {
        dotnet pack $project -c Debug -o $packOut --nologo --no-build -m:1 -nr:false -p:UseSharedCompilation=false
    }
    Stop-OnFailure 'tests (pack src/Fuaran.Policy)'

    $global:LASTEXITCODE = 0
    if ($SkipBuild) {
        dotnet run --project (Join-Path 'tests' 'Fuaran.Policy.Tests') -c Debug -- --summary
    }
    else {
        dotnet run --project (Join-Path 'tests' 'Fuaran.Policy.Tests') -c Debug --no-build -- --summary
    }
    Stop-OnFailure 'tests (Fuaran.Policy.Tests)'
}

# 6. fable (transpile + execute shared corpus & evaluator suite under Node)
if ($SkipFable) {
    Write-Skip 'fable' '-SkipFable'
}
else {
    Write-Stage 'fable'
    $nodeProject = Join-Path 'tests' 'Fuaran.Policy.Tests' 'Node'
    $nodeOut = Join-Path $nodeProject 'output'
    if (Test-Path -LiteralPath $nodeOut) { Remove-Item -LiteralPath $nodeOut -Recurse -Force }
    $global:LASTEXITCODE = 0
    dotnet fable (Join-Path $nodeProject 'Fuaran.Policy.Tests.Node.fsproj') -o $nodeOut --noCache
    Stop-OnFailure 'fable (transpile tests/Fuaran.Policy.Tests/Node)'

    $global:LASTEXITCODE = 0
    $node = Get-Command node -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($null -eq $node) {
        Write-Host 'the Node runner needs node, and there is no node on PATH' -ForegroundColor Red
        $global:LASTEXITCODE = 1
    }
    else {
        & $node.Source (Join-Path $nodeOut 'Main.js')
    }
    Stop-OnFailure 'fable (shared cases under Node)'
}

if ($skipped.Count -gt 0) {
    Write-Host "`nEvery stage that ran passed. SKIPPED, and not checked by this run: $($skipped -join ', ')." -ForegroundColor Yellow
}
else {
    Write-Host "`nEvery stage passed." -ForegroundColor Green
}
exit 0
