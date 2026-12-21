param(
    [string]$EnvFile = (Join-Path (Resolve-Path (Join-Path $PSScriptRoot "..")).Path "configs\build.env"),
    [string]$Configuration = "",
    [string]$Platform = "",
    [string]$PlatformToolset = "",
    [string]$WindowsTargetPlatformVersion = "",
    [string]$MSBuildPath = "",
    [switch]$Clean
)

$ErrorActionPreference = "Stop"

# Load optional configs/build.env (key=value); explicit params and process env win.
if (Test-Path $EnvFile) {
    Get-Content $EnvFile | ForEach-Object {
        $line = $_.Trim()
        if (-not $line -or $line.StartsWith("#")) { return }
        $idx = $line.IndexOf("=")
        if ($idx -lt 1) { return }
        $k = $line.Substring(0, $idx).Trim()
        $v = $line.Substring($idx + 1).Trim().Trim('"').Trim("'")
        if ($k -and $v -and -not (Test-Path "Env:$k")) {
            Set-Item -Path "Env:$k" -Value $v
        }
    }
}

if (-not $Configuration) { $Configuration = if ($env:LOOMIX_BUILD_CONFIG) { $env:LOOMIX_BUILD_CONFIG } else { "Release" } }
if (-not $Platform) { $Platform = if ($env:LOOMIX_BUILD_PLATFORM) { $env:LOOMIX_BUILD_PLATFORM } else { "x64" } }
if (-not $PlatformToolset) { $PlatformToolset = if ($env:LOOMIX_PLATFORM_TOOLSET) { $env:LOOMIX_PLATFORM_TOOLSET } else { "v145" } }
if (-not $WindowsTargetPlatformVersion) { $WindowsTargetPlatformVersion = if ($env:LOOMIX_WINDOWS_SDK) { $env:LOOMIX_WINDOWS_SDK } else { "10.0.26100.0" } }
if (-not $MSBuildPath) {
    $MSBuildPath = if ($env:LOOMIX_MSBUILD_PATH) {
        $env:LOOMIX_MSBUILD_PATH
    } else {
        "C:\Program Files\Microsoft Visual Studio\18\Professional\MSBuild\Current\Bin\amd64\MSBuild.exe"
    }
}

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$ZtRel = if ($env:LOOMIX_ZT_SRC_DIR) { $env:LOOMIX_ZT_SRC_DIR } else { "third_party\ZeroTierOne" }
$ZtRoot = if ([System.IO.Path]::IsPathRooted($ZtRel)) { $ZtRel } else { Join-Path $RepoRoot $ZtRel }
$SolutionDir = (Join-Path $ZtRoot "windows") + "\"
$ProjectPath = Join-Path $ZtRoot "windows\ZeroTierOne\ZeroTierOne.vcxproj"
$BuildOutExe = Join-Path $ZtRoot "windows\Build\$Platform\$Configuration\zerotier-one_x64.exe"
$DistDir = Join-Path $RepoRoot "dist\windows-x86_64"
$DistExe = Join-Path $DistDir "zerotier-one_x64.exe"

if (-not (Test-Path $MSBuildPath)) {
    throw "MSBuild not found at: $MSBuildPath"
}
if (-not (Test-Path $ProjectPath)) {
    throw "ZeroTierOne project not found at: $ProjectPath"
}

$Targets = if ($Clean) { "Clean;Build" } else { "Build" }

$MSBuildArgs = @(
    $ProjectPath,
    "/t:$Targets",
    "/p:Configuration=$Configuration",
    "/p:Platform=$Platform",
    "/p:PlatformToolset=$PlatformToolset",
    "/p:WindowsTargetPlatformVersion=$WindowsTargetPlatformVersion",
    "/p:SolutionDir=$SolutionDir",
    "/m",
    "/nologo",
    "/verbosity:minimal"
)

Write-Host "Building ZeroTierOne ($Configuration|$Platform, toolset=$PlatformToolset, sdk=$WindowsTargetPlatformVersion)..."
$sw = [System.Diagnostics.Stopwatch]::StartNew()
& $MSBuildPath @MSBuildArgs
$exitCode = $LASTEXITCODE
$sw.Stop()

if ($exitCode -ne 0) {
    throw "MSBuild failed with exit code $exitCode after $([math]::Round($sw.Elapsed.TotalSeconds, 2))s"
}

if (-not (Test-Path $BuildOutExe)) {
    throw "Expected build output not found: $BuildOutExe"
}

New-Item -ItemType Directory -Force -Path $DistDir | Out-Null
Copy-Item -Path $BuildOutExe -Destination $DistExe -Force

$fi = Get-Item $DistExe
$hash = (Get-FileHash -Path $DistExe -Algorithm SHA256).Hash.ToLowerInvariant()
Write-Host ("Build succeeded in {0:F2}s" -f $sw.Elapsed.TotalSeconds)
Write-Host ("Artifact: {0}" -f $DistExe)
Write-Host ("Size: {0} bytes" -f $fi.Length)
Write-Host ("SHA-256: {0}" -f $hash)
