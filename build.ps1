<#
.SYNOPSIS
    build.ps1 ? cross-compile bypass.a (arm64-apple-ios) from Windows.

.DESCRIPTION
    Compiles fishhook.c + sigscan.c + bypass.mm with clang targeting
    arm64-apple-ios12.0, archives into bypass.a via llvm-ar.

    Requirements:
      - LLVM for Windows (clang.exe, llvm-ar.exe on PATH or -LlvmDir)
      - theos iPhoneOS SDK (auto-cloned to ./.sdk if missing, or -SdkPath)

.EXAMPLE
    .\build.ps1
    .\build.ps1 -LlvmDir "C:\Program Files\LLVM\bin"
    .\build.ps1 -SdkPath "C:\theos\sdks\iPhoneOS14.5.sdk"
    .\build.ps1 -Clean
#>

[CmdletBinding()]
param(
    [string]$LlvmDir = "",
    [string]$SdkPath = "",
    [string]$SdkUrl  = "https://github.com/theos/sdks.git",
    [string]$MinVer  = "12.0",
    [switch]$Clean,
    [switch]$VerboseTools
)

$ErrorActionPreference = "Stop"

function Write-Step([string]$msg) {
    Write-Host ""
    Write-Host "==> $msg" -ForegroundColor Cyan
}
function Write-Ok([string]$msg)   { Write-Host "    $msg" -ForegroundColor Green }
function Write-Bad([string]$msg)  { Write-Host "    $msg" -ForegroundColor Red }

function Find-Tool {
    param([string]$Name, [string[]]$Candidates)
    foreach ($c in $Candidates) {
        if ($c -and (Test-Path $c)) { return $c }
    }
    $cmd = Get-Command $Name -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    return $null
}

$Root = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }
Set-Location $Root

Write-Step "Locating LLVM toolchain"

$llvmCandidates = @()
if ($LlvmDir) { $llvmCandidates += $LlvmDir }
$llvmCandidates += @(
    "C:\Program Files\LLVM\bin",
    "C:\Program Files (x86)\LLVM\bin",
    "$env:LOCALAPPDATA\Programs\LLVM\bin",
    "C:\LLVM\bin"
)

$clang   = Find-Tool "clang.exe"   ($llvmCandidates | ForEach-Object { Join-Path $_ "clang.exe" })
$clangxx = Find-Tool "clang++.exe" ($llvmCandidates | ForEach-Object { Join-Path $_ "clang++.exe" })
$llvmar  = Find-Tool "llvm-ar.exe" ($llvmCandidates | ForEach-Object { Join-Path $_ "llvm-ar.exe" })

if (-not $clang)   { Write-Bad "clang.exe not found.  winget install LLVM.LLVM"; exit 1 }
if (-not $clangxx) { Write-Bad "clang++.exe not found."; exit 1 }
if (-not $llvmar)  { Write-Bad "llvm-ar.exe not found."; exit 1 }

Write-Ok "clang   : $clang"
Write-Ok "clang++ : $clangxx"
Write-Ok "llvm-ar : $llvmar"

Write-Step "Locating iPhoneOS SDK"

if (-not $SdkPath) {
    $localSdkDir = Join-Path $Root ".sdk"
    if (Test-Path $localSdkDir) {
        $found = Get-ChildItem -Path $localSdkDir -Directory -Filter "iPhoneOS*.sdk" -ErrorAction SilentlyContinue |
                 Sort-Object Name | Select-Object -First 1
        if ($found) { $SdkPath = $found.FullName }
    }
}

if (-not $SdkPath) {
    Write-Host "    No SDK given and none cached in .\.sdk ? cloning theos/sdks..." -ForegroundColor Yellow
    $localSdkDir = Join-Path $Root ".sdk"
    if (-not (Test-Path $localSdkDir)) {
        $git = Get-Command git -ErrorAction SilentlyContinue
        if (-not $git) {
            Write-Bad "git not found ? needed once to fetch the SDK. Install git or pass -SdkPath."
            exit 1
        }
        New-Item -ItemType Directory -Path $localSdkDir | Out-Null
        & git clone --depth 1 $SdkUrl $localSdkDir
        if ($LASTEXITCODE -ne 0) { Write-Bad "git clone failed."; exit 1 }
    }
    $found = Get-ChildItem -Path $localSdkDir -Directory -Filter "iPhoneOS*.sdk" -ErrorAction SilentlyContinue |
             Sort-Object Name | Select-Object -First 1
    if (-not $found) { Write-Bad "No iPhoneOS*.sdk found inside $localSdkDir"; exit 1 }
    $SdkPath = $found.FullName
}

if (-not (Test-Path $SdkPath)) {
    Write-Bad "SDK path does not exist: $SdkPath"; exit 1
}
Write-Ok "SDK : $SdkPath"

if ($Clean) {
    Write-Step "Clean"
    Remove-Item -Force -ErrorAction SilentlyContinue fishhook.o, sigscan.o, bypass.o, bypass.a
    Write-Ok "removed old .o and bypass.a"
}

$target = "arm64-apple-ios$MinVer"

function Invoke-Compile {
    param(
        [string]$Compiler,
        [string[]]$SourceFiles,
        [string]$OutObj,
        [string[]]$ExtraFlags
    )
    $argList = @(
        "-target", $target,
        "-isysroot", $SdkPath,
        "-O2",
        "-c"
    ) + $ExtraFlags + $SourceFiles + @("-o", $OutObj)

    if ($VerboseTools) { Write-Host "    $Compiler $($argList -join ' ')" -ForegroundColor DarkGray }
    & $Compiler @argList
    if ($LASTEXITCODE -ne 0) {
        Write-Bad "compile failed for $OutObj"
        exit 1
    }
}

Write-Step "[1/3] fishhook.c"
Invoke-Compile -Compiler $clang -SourceFiles @("fishhook.c") -OutObj "fishhook.o" -ExtraFlags @("-I$Root")
Write-Ok "fishhook.o"

Write-Step "[2/3] sigscan.c"
Invoke-Compile -Compiler $clang -SourceFiles @("sigscan.c") -OutObj "sigscan.o" -ExtraFlags @("-I$Root")
Write-Ok "sigscan.o"

Write-Step "[3/3] bypass.mm"
Invoke-Compile -Compiler $clangxx -SourceFiles @("bypass.mm") -OutObj "bypass.o" -ExtraFlags @(
    "-I$Root",
    "-std=c++17",
    "-fobjc-arc",
    "-fobjc-runtime=ios-12.0",
    "-D__IPHONE_OS_VERSION_MIN_REQUIRED=120000"
)
Write-Ok "bypass.o"

Write-Step "Archiving bypass.a"
if (Test-Path bypass.a) { Remove-Item -Force bypass.a }
& $llvmar rcs bypass.a bypass.o fishhook.o sigscan.o
if ($LASTEXITCODE -ne 0) { Write-Bad "llvm-ar failed"; exit 1 }
if (-not (Test-Path bypass.a)) { Write-Bad "bypass.a not produced"; exit 1 }

$size = (Get-Item bypass.a).Length
Write-Host ""
Write-Ok "built: $Root\bypass.a ($size bytes)"

Write-Step "Exported symbols (quick check)"
$nm = Find-Tool "llvm-nm.exe" ($llvmCandidates | ForEach-Object { Join-Path $_ "llvm-nm.exe" })
if ($nm) {
    & $nm -gU bypass.a 2>$null | Select-Object -First 40 | ForEach-Object { Write-Host "    $_" }
} else {
    Write-Host "    llvm-nm not found ? skipping symbol dump" -ForegroundColor DarkGray
}

Write-Host ""
Write-Ok "done."