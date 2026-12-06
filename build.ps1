param(
    [switch]$RunTests,
    [switch]$RunAttacks,
    [switch]$RunAll
)

if ($RunAll) {
    $RunTests = $true
    $RunAttacks = $true
}

$ErrorActionPreference = "Stop"

$RepoRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $RepoRoot

$Compiler = "C:\msys64\ucrt64\bin\g++.exe"
$MsysBin = "C:\msys64\ucrt64\bin"
$OpenSslInclude = "C:\msys64\ucrt64\include"
$OpenSslLib = "C:\msys64\ucrt64\lib"

if (-not (Test-Path $Compiler)) {
    Write-Error "MSYS2 UCRT64 g++ compiler not found at $Compiler"
    exit 1
}

# Ensure MSYS2 UCRT64 bin directory is on PATH so runtime OpenSSL DLLs resolve
if (-not ($env:PATH -split ';' | Where-Object { $_ -eq $MsysBin })) {
    $env:PATH = "$MsysBin;$env:PATH"
}

$BuildDir = Join-Path $RepoRoot "build"
if (-not (Test-Path $BuildDir)) {
    New-Item -ItemType Directory -Path $BuildDir | Out-Null
}

$CommonFlags = @(
    "-std=c++17",
    "-Wall",
    "-Wextra",
    "-Wpedantic",
    "-O2",
    "-I$RepoRoot\include",
    "-I$OpenSslInclude"
)

$LinkFlags = @(
    "-L$OpenSslLib",
    "-lcrypto"
)

$CoreSources = @(
    "$RepoRoot\src\key_manager.cpp",
    "$RepoRoot\src\aes_encryption.cpp",
    "$RepoRoot\src\rsa_encryption.cpp",
    "$RepoRoot\src\messaging.cpp"
)

$AppSources = $CoreSources + @(
    "$RepoRoot\src\main.cpp",
    "$RepoRoot\tests\test_crypto.cpp"
)

$TestSources = $CoreSources + @(
    "$RepoRoot\tests\test_crypto.cpp"
)

$AttackSources = $CoreSources + @(
    "$RepoRoot\attacks\rsa_factorization.cpp",
    "$RepoRoot\attacks\mitm_tamper_attack.cpp",
    "$RepoRoot\attacks\gcm_nonce_reuse.cpp",
    "$RepoRoot\attacks\rsa_malleability.cpp",
    "$RepoRoot\attacks\replay_attack.cpp",
    "$RepoRoot\attacks\attack_suite.cpp"
)

$AppExe = Join-Path $BuildDir "hybrid_messaging.exe"
$TestExe = Join-Path $BuildDir "test_crypto.exe"
$AttackExe = Join-Path $BuildDir "attack_suite.exe"

Write-Host "Building Hybrid Cryptographic Secure Messaging application..."
& $Compiler @CommonFlags @AppSources -o $AppExe @LinkFlags
if ($LASTEXITCODE -ne 0) {
    Write-Error "Build failed for hybrid_messaging.exe"
    exit $LASTEXITCODE
}

Write-Host "Building automated cryptographic test suite..."
& $Compiler @CommonFlags "-DBUILD_TEST_EXECUTABLE" @TestSources -o $TestExe @LinkFlags
if ($LASTEXITCODE -ne 0) {
    Write-Error "Build failed for test_crypto.exe"
    exit $LASTEXITCODE
}

Write-Host "Building cryptographic attack simulation suite..."
& $Compiler @CommonFlags "-I$RepoRoot\attacks" @AttackSources -o $AttackExe @LinkFlags
if ($LASTEXITCODE -ne 0) {
    Write-Error "Build failed for attack_suite.exe"
    exit $LASTEXITCODE
}

Write-Host "Build succeeded!"
Write-Host "  Application  : $AppExe"
Write-Host "  Test Runner  : $TestExe"
Write-Host "  Attack Suite : $AttackExe"

$OverallExitCode = 0

if ($RunTests) {
    Write-Host ""
    & $TestExe
    if ($LASTEXITCODE -ne 0) {
        $OverallExitCode = $LASTEXITCODE
    }
}

if ($RunAttacks) {
    Write-Host ""
    & $AttackExe
    if ($LASTEXITCODE -ne 0) {
        $OverallExitCode = $LASTEXITCODE
    }
}

if ($RunTests -or $RunAttacks) {
    Write-Host ""
    if ($OverallExitCode -eq 0) {
        Write-Host "ALL EXECUTED TEST SUITES PASSED (exit code 0)."
    } else {
        Write-Host "TEST SUITE FAILURE DETECTED (exit code $OverallExitCode)."
    }
    exit $OverallExitCode
}
