[CmdletBinding()]
param(
    [string]$OutputDir = "",
    [switch]$SkipFrontendInstall,
    [switch]$StandaloneOnly
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

function Write-Step([string]$Message) {
    Write-Host "==> $Message" -ForegroundColor Cyan
}

function Invoke-Checked {
    param(
        [Parameter(Mandatory = $true)][string]$FilePath,
        [Parameter()][string[]]$Arguments = @(),
        [Parameter()][string]$ErrorMessage = "Command failed"
    )
    & $FilePath @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "$ErrorMessage (exit code $LASTEXITCODE): $FilePath $($Arguments -join ' ')"
    }
}

function Resolve-RepoRoot {
    return (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
}

function Get-CargoTauriCommand {
    if (Get-Command cargo-tauri -ErrorAction SilentlyContinue) {
        return @{ FilePath = "cargo-tauri"; PrefixArgs = @() }
    }
    & cargo tauri --version *> $null
    if ($LASTEXITCODE -eq 0) {
        return @{ FilePath = "cargo"; PrefixArgs = @("tauri") }
    }
    return $null
}

function Get-MakensisPath {
    $cmd = Get-Command makensis -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    $candidates = @(
        "C:\Program Files (x86)\NSIS\makensis.exe",
        "C:\Program Files\NSIS\makensis.exe"
    )
    foreach ($c in $candidates) {
        if (Test-Path -LiteralPath $c) { return $c }
    }
    return $null
}

function Find-SignTool {
    $cmd = Get-Command signtool.exe -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    $kitsRoot = "C:\Program Files (x86)\Windows Kits\10\bin"
    if (Test-Path -LiteralPath $kitsRoot) {
        $found = Get-ChildItem -LiteralPath $kitsRoot -Recurse -Filter signtool.exe -File -ErrorAction SilentlyContinue |
            Where-Object { $_.FullName -match "\\x64\\signtool\.exe$" } |
            Sort-Object FullName -Descending |
            Select-Object -First 1
        if ($found) { return $found.FullName }
        $foundAny = Get-ChildItem -LiteralPath $kitsRoot -Recurse -Filter signtool.exe -File -ErrorAction SilentlyContinue |
            Sort-Object FullName -Descending |
            Select-Object -First 1
        if ($foundAny) { return $foundAny.FullName }
    }
    return $null
}

function Get-HostTriple {
    $line = (& rustc -vV | Where-Object { $_ -match '^host:' } | Select-Object -First 1)
    if (-not $line) { throw "Could not determine the Rust host triple from 'rustc -vV'." }
    return (($line -replace '^host:\s*', '').Trim())
}

# Stage the daemon + stdio-bridge sidecars where the Tauri bundler looks
# for externalBin entries (binaries/<name>-<host-triple>.exe beside
# tauri.conf.json). The staged files are build artifacts only (gitignored).
function Stage-SidecarBinaries {
    param([string]$DesktopDir, [string]$ReleaseDir)
    $triple = Get-HostTriple
    $binDir = Join-Path $DesktopDir "binaries"
    New-Item -ItemType Directory -Force -Path $binDir | Out-Null
    foreach ($name in @("sweeper-daemon", "sweeper-stdio-bridge")) {
        $src = Join-Path $ReleaseDir "$name.exe"
        if (-not (Test-Path -LiteralPath $src)) {
            throw "Sidecar binary not found after build: $src"
        }
        $dest = Join-Path $binDir "$name-$triple.exe"
        Copy-Item -LiteralPath $src -Destination $dest -Force
        # Prove the staged file is the real build output, not a placeholder
        # build.rs may have created for compile-time config validation.
        $srcHash = (Get-FileHash -LiteralPath $src -Algorithm SHA256).Hash
        $destHash = (Get-FileHash -LiteralPath $dest -Algorithm SHA256).Hash
        if ($srcHash -ne $destHash) {
            throw "Staged sidecar hash mismatch (placeholder not overwritten?): $dest"
        }
        Write-Host "Staged sidecar: $dest"
    }
}

function Get-TauriConf([string]$RepoRoot) {
    $confPath = Join-Path $RepoRoot "app\bridge\sweeper-desktop\tauri.conf.json"
    if (-not (Test-Path -LiteralPath $confPath)) {
        throw "Tauri config not found: $confPath"
    }
    $conf = Get-Content -LiteralPath $confPath -Raw | ConvertFrom-Json
    return [pscustomobject]@{ Path = $confPath; Data = $conf }
}

function Copy-IfExists {
    param([string]$Source, [string]$DestinationDir, [string]$DestinationName)
    if (-not (Test-Path -LiteralPath $Source)) { return $null }
    $dest = Join-Path $DestinationDir $DestinationName
    Copy-Item -LiteralPath $Source -Destination $dest -Force
    return $dest
}

function Get-SigningConfig {
    $pfx = [Environment]::GetEnvironmentVariable("SWEEPER_CERT_PFX_PATH")
    $pfxPwd = [Environment]::GetEnvironmentVariable("SWEEPER_CERT_PASSWORD")
    $thumb = [Environment]::GetEnvironmentVariable("SWEEPER_CERT_THUMBPRINT")
    $ts = [Environment]::GetEnvironmentVariable("SWEEPER_TIMESTAMP_URL")
    $hasPfx = -not [string]::IsNullOrWhiteSpace($pfx)
    $hasThumb = -not [string]::IsNullOrWhiteSpace($thumb)
    if (-not $hasPfx -and -not $hasThumb) {
        return @{ Enabled = $false; Reason = "Signing credentials not configured; skipping Authenticode signing." }
    }
    if ($hasPfx -and -not (Test-Path -LiteralPath $pfx)) {
        throw "SWEEPER_CERT_PFX_PATH is set but file does not exist: $pfx"
    }
    $signtool = Find-SignTool
    if (-not $signtool) {
        throw "Signing requested but signtool.exe was not found on PATH or in Windows Kits."
    }
    return @{
        Enabled = $true
        SignTool = $signtool
        PfxPath = $pfx
        PfxPassword = $pfxPwd
        Thumbprint = $thumb
        TimestampUrl = $ts
    }
}

function Invoke-SignExe {
    param([string]$ExePath, [hashtable]$Config)
    $args = @("sign", "/fd", "SHA256")
    if (-not [string]::IsNullOrWhiteSpace($Config.TimestampUrl)) {
        $args += @("/tr", $Config.TimestampUrl, "/td", "SHA256")
    }
    if (-not [string]::IsNullOrWhiteSpace($Config.Thumbprint)) {
        $args += @("/sha1", $Config.Thumbprint)
    } elseif (-not [string]::IsNullOrWhiteSpace($Config.PfxPath)) {
        $args += @("/f", $Config.PfxPath)
        if (-not [string]::IsNullOrWhiteSpace($Config.PfxPassword)) {
            $args += @("/p", $Config.PfxPassword)
        }
    } else {
        throw "Signing configuration missing certificate selector."
    }
    $args += $ExePath
    Invoke-Checked -FilePath $Config.SignTool -Arguments $args -ErrorMessage "signtool sign failed for $ExePath"
    Invoke-Checked -FilePath $Config.SignTool -Arguments @("verify", "/pa", $ExePath) -ErrorMessage "signtool verify failed for $ExePath"
}

# Absolute, dot-segment-free form of a path. Relative paths anchor
# on the PowerShell location (where the caller invoked the script),
# not the process current directory, which PowerShell does not keep
# in sync under Set-Location. Rooted drive-less paths ('\artifacts')
# and drive-relative paths ('C:artifacts') anchor on PowerShell's
# current drive/location for the same reason: .NET GetFullPath would
# pick the process drive, which can differ from PowerShell's drive.
# Resolve through PowerShell's path handling first, then let .NET
# collapse any remaining dot segments.
function ConvertTo-FullPath {
    param([string]$PathValue)
    # Reject non-filesystem PSDrive input before resolution: PowerShell
    # strips the provider prefix (e.g. 'Env:\FOO' becomes 'FOO'), so
    # feeding that to .NET GetFullPath would silently misanchor it
    # under the process current directory instead of its provider.
    if (-not [string]::IsNullOrEmpty($PathValue)) {
        $driveMatch = [regex]::Match($PathValue, '^([A-Za-z0-9_]+):')
        if ($driveMatch.Success) {
            $driveName = $driveMatch.Groups[1].Value
            $drive = Get-PSDrive -Name $driveName -ErrorAction SilentlyContinue
            if ($null -eq $drive) {
                throw "Input path '$PathValue' specifies unknown PSDrive '$driveName'; refusing to resolve a non-filesystem path as a filesystem path."
            }
            if ($drive.Provider.Name -ne 'FileSystem') {
                throw "Input path '$PathValue' uses PSDrive '$driveName' whose provider '$($drive.Provider.Name)' is not 'FileSystem'; refusing to resolve a non-filesystem path as a filesystem path."
            }
        }
    }
    $resolved = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($PathValue)
    # Defence in depth: PS resolution of a filesystem input yields a
    # fully qualified drive-absolute or UNC path. Anything else (e.g.
    # a relative input resolved under a non-filesystem location)
    # would be misanchored by GetFullPath, so fail closed.
    # (Path.IsPathFullyQualified is unavailable on .NET Framework.)
    $isFullyQualified = ($resolved -match '^[A-Za-z]:[/\\]') -or ($resolved -match '^[/\\]{2}[^/\\]+[/\\][^/\\]+')
    if (-not $isFullyQualified) {
        throw "Input path '$PathValue' resolved to '$resolved', which is not a fully qualified filesystem path; refusing to resolve it as a filesystem path."
    }
    return [System.IO.Path]::GetFullPath($resolved)
}

# Path of an artifact relative to the output directory, with forward
# slashes (the daemon ships in a versioned subdirectory; SHA256SUMS
# entries name paths, not bare file names).
function Get-RelativeArtifactPath {
    param([string]$Directory, [string]$FullName)
    # Normalize the directory to a full path first: with a relative
    # -OutputDir the raw string is shorter than the absolute
    # $FullName prefix, so substring arithmetic would start inside
    # the absolute path and corrupt the manifest key. Normalization
    # also resolves dot segments and trailing separators.
    $root = (ConvertTo-FullPath $Directory).TrimEnd('\', '/')
    $full = ConvertTo-FullPath $FullName
    return $full.Substring($root.Length + 1).Replace('\', '/')
}

function Get-ExeArtifacts {
    param([string]$Directory)
    $files = @(Get-ChildItem -LiteralPath $Directory -File -Recurse -Filter *.exe)
    return @($files | Sort-Object { Get-RelativeArtifactPath -Directory $Directory -FullName $_.FullName })
}

function Write-Sha256Sums {
    param([string]$Directory)
    $exeFiles = @(Get-ExeArtifacts -Directory $Directory)
    if ($exeFiles.Count -eq 0) {
        throw "No .exe artifacts found in output directory for checksum generation: $Directory"
    }
    $lines = foreach ($f in $exeFiles) {
        $hash = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        $relative = Get-RelativeArtifactPath -Directory $Directory -FullName $f.FullName
        "$hash  $relative"
    }
    $content = ($lines -join "`n") + "`n"
    $shaPath = Join-Path $Directory "SHA256SUMS.txt"
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($shaPath, $content, $utf8NoBom)
    return $shaPath
}

function Verify-Sha256Sums {
    param([string]$Directory, [string]$ShaPath)
    $shaLines = @(Get-Content -LiteralPath $ShaPath -Encoding UTF8)
    $expected = @{}
    foreach ($line in $shaLines) {
        if ([string]::IsNullOrWhiteSpace($line)) { continue }
        $m = [regex]::Match($line, '^([0-9a-f]{64})  (.+)$')
        if (-not $m.Success) {
            throw "Invalid SHA256SUMS.txt line format: $line"
        }
        $expected[$m.Groups[2].Value] = $m.Groups[1].Value
    }
    $exeFiles = @(Get-ExeArtifacts -Directory $Directory)
    if ($expected.Count -ne $exeFiles.Count) {
        throw "SHA256SUMS.txt entry count ($($expected.Count)) does not match .exe artifact count ($($exeFiles.Count))."
    }
    foreach ($f in $exeFiles) {
        $relative = Get-RelativeArtifactPath -Directory $Directory -FullName $f.FullName
        if (-not $expected.ContainsKey($relative)) {
            throw "SHA256SUMS.txt missing entry for artifact: $relative"
        }
        $actual = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actual -ne $expected[$relative]) {
            throw "Checksum mismatch for ${relative}: expected $($expected[$relative]) actual $actual"
        }
    }
    foreach ($name in $expected.Keys) {
        $path = Join-Path $Directory $name
        if (-not (Test-Path -LiteralPath $path)) {
            throw "SHA256SUMS.txt lists missing file: $name"
        }
    }
}

function Resolve-OutputDirectory {
    param([string]$RequestedOutputDir, [string]$RepoRoot)
    if ([string]::IsNullOrWhiteSpace($RequestedOutputDir)) {
        return ConvertTo-FullPath (Join-Path $RepoRoot "target\release-artifacts\windows")
    }
    # Normalize once, before copying or hashing: a relative or
    # dot-segment-laden -OutputDir must become the same absolute
    # root the artifact $FullName values are measured against.
    return ConvertTo-FullPath $RequestedOutputDir
}

function Initialize-CargoTargetDir {
    param([string]$RepoRoot)
    if ([string]::IsNullOrWhiteSpace($env:CARGO_TARGET_DIR)) {
        $env:CARGO_TARGET_DIR = Join-Path $RepoRoot "target"
    }
    $env:CARGO_TARGET_DIR = [System.IO.Path]::GetFullPath($env:CARGO_TARGET_DIR)
}

function Get-ProductInfo {
    param($Tauri)
    $productName = [string]$Tauri.Data.productName
    $version = [string]$Tauri.Data.version
    if ([string]::IsNullOrWhiteSpace($productName) -or [string]::IsNullOrWhiteSpace($version)) {
        throw "Missing productName or version in $($Tauri.Path)"
    }
    return [pscustomobject]@{ ProductName = $productName; Version = $version }
}

function Invoke-FrontendStage {
    param(
        [switch]$SkipFrontendInstall,
        [string]$RepoRoot,
        [string]$FrontendDir
    )
    if (-not $SkipFrontendInstall) {
        Write-Step "Building frontend (pnpm install --frozen-lockfile && pnpm run build)"
        Push-Location $RepoRoot
        try {
            Invoke-Checked -FilePath "pnpm" -Arguments @("--dir", $FrontendDir, "install", "--frozen-lockfile") -ErrorMessage "pnpm install failed"
            Invoke-Checked -FilePath "pnpm" -Arguments @("--dir", $FrontendDir, "run", "build") -ErrorMessage "pnpm build failed"
        } finally {
            Pop-Location
        }
    } else {
        Write-Step "Skipping frontend install/build steps (-SkipFrontendInstall)"
        $distIndex = Join-Path $FrontendDir "dist\index.html"
        if (-not (Test-Path -LiteralPath $distIndex)) {
            throw "Frontend dist is missing ($distIndex). Run without -SkipFrontendInstall or build frontend first."
        }
    }
}

function Assert-NsisBundlePrerequisites {
    param(
        $TauriCmd,
        [string]$NsisPath
    )
    if (-not $TauriCmd) {
        throw "Tauri CLI is required for default packaging mode (NSIS installer) but was not found. Install @tauri-apps/cli/cargo-tauri or run with -StandaloneOnly for standalone-only packaging."
    }
    if (-not $NsisPath) {
        throw "NSIS (makensis.exe) is required for default packaging mode but was not found on PATH or in standard install locations. Install NSIS or run with -StandaloneOnly."
    }
}

function Invoke-NsisBundleBuild {
    param(
        [string]$DesktopDir,
        $TauriCmd
    )
    Write-Step "Building NSIS bundle via Tauri CLI (--bundles nsis, --no-sign, --ci, --locked) from sweeper-desktop directory"
    # Tauri v2 CLI discovers tauri.conf.json/Cargo.toml from cwd; --manifest-path/--config are not accepted for `tauri build`.
    Push-Location $DesktopDir
    try {
        $tauriArgs = @()
        $tauriArgs += $TauriCmd.PrefixArgs
        $tauriArgs += @("build", "--bundles", "nsis", "--no-sign", "--ci", "--", "--locked")
        Invoke-Checked -FilePath $TauriCmd.FilePath -Arguments $tauriArgs -ErrorMessage "Tauri NSIS bundle build failed"
    } finally {
        Pop-Location
    }
}

function Write-StandaloneNsisSkip {
    param(
        $TauriCmd,
        [string]$NsisPath
    )
    Write-Step "Standalone-only mode requested (-StandaloneOnly): skipping NSIS bundle generation"
    if (-not $TauriCmd) { Write-Host "Tauri CLI: not detected (not required in -StandaloneOnly mode)." }
    if (-not $NsisPath) { Write-Host "NSIS (makensis): not detected (not required in -StandaloneOnly mode)." }
}

function Invoke-NsisBundleStage {
    param(
        [switch]$StandaloneOnly,
        [string]$DesktopDir
    )
    $nsisPath = Get-MakensisPath
    if ($StandaloneOnly) {
        Write-StandaloneNsisSkip -TauriCmd $null -NsisPath $nsisPath
        return
    }
    $tauriCmd = Get-CargoTauriCommand
    Assert-NsisBundlePrerequisites -TauriCmd $tauriCmd -NsisPath $nsisPath
    Invoke-NsisBundleBuild -DesktopDir $DesktopDir -TauriCmd $tauriCmd
}

function Reset-OutputDirectory {
    param([string]$OutputDir)
    if (Test-Path -LiteralPath $OutputDir) {
        Write-Step "Cleaning output directory: $OutputDir"
        Remove-Item -LiteralPath $OutputDir -Recurse -Force
    }
    New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null
}

function Copy-StandaloneArtifacts {
    param(
        [string]$OutputDir,
        [string]$ReleaseDir,
        [string]$ProductName,
        [string]$Version
    )
    $standaloneSrc = Join-Path $ReleaseDir "sweeper-desktop.exe"
    if (-not (Test-Path -LiteralPath $standaloneSrc)) {
        throw "Standalone executable not found after build: $standaloneSrc"
    }
    $standaloneName = "$ProductName-$Version-windows-x64-standalone.exe"
    $copiedStandalone = Copy-IfExists -Source $standaloneSrc -DestinationDir $OutputDir -DestinationName $standaloneName
    if (-not $copiedStandalone) { throw "Failed to copy standalone executable to output directory." }
    Write-Host "Standalone artifact: $copiedStandalone"

    # Daemon standalone artifact (#201): shipped inside a versioned
    # directory under its canonical name `sweeper-daemon.exe`, because
    # the daemon's autostart plan validation rejects any other basename
    # (a renamed copy cannot register its per-user autostart task).
    $daemonDirName = "$ProductName-$Version-windows-x64-daemon"
    $daemonDir = Join-Path $OutputDir $daemonDirName
    New-Item -ItemType Directory -Force -Path $daemonDir | Out-Null
    $daemonSrc = Join-Path $ReleaseDir "sweeper-daemon.exe"
    $copiedDaemon = Copy-IfExists -Source $daemonSrc -DestinationDir $daemonDir -DestinationName "sweeper-daemon.exe"
    if (-not $copiedDaemon) { throw "Failed to copy daemon artifact: $daemonSrc" }
    Write-Host "Daemon artifact: $copiedDaemon"

    # Stdio-bridge standalone artifact (#201): the binary the NSIS
    # installer ships as a sidecar. It has no basename requirement, so
    # it keeps the flat versioned file name.
    $bridgeSrc = Join-Path $ReleaseDir "sweeper-stdio-bridge.exe"
    $bridgeName = "$ProductName-$Version-windows-x64-stdio-bridge.exe"
    $copiedBridge = Copy-IfExists -Source $bridgeSrc -DestinationDir $OutputDir -DestinationName $bridgeName
    if (-not $copiedBridge) { throw "Failed to copy sidecar artifact: $bridgeSrc" }
    Write-Host "Sidecar artifact: $copiedBridge"
}

function Invoke-InstallerArtifactStage {
    param(
        [pscustomobject]$Stage
    )
    if (-not $Stage.StandaloneOnly) {
        if (-not (Test-Path -LiteralPath $Stage.BundleNsisDir)) {
            throw "NSIS bundle output directory not found: $($Stage.BundleNsisDir)"
        }
        $nsisInstallers = @(Get-ChildItem -LiteralPath $Stage.BundleNsisDir -File -Filter *.exe | Sort-Object LastWriteTime -Descending)
        if (-not $nsisInstallers -or $nsisInstallers.Count -eq 0) {
            throw "No NSIS installer .exe produced in $($Stage.BundleNsisDir)"
        }
        $installerSrc = $nsisInstallers[0].FullName
        $installerName = "$($Stage.ProductName)-$($Stage.Version)-windows-x64-nsis-setup.exe"
        $copiedInstaller = Copy-IfExists -Source $installerSrc -DestinationDir $Stage.OutputDir -DestinationName $installerName
        if (-not $copiedInstaller) { throw "Failed to copy NSIS installer to output directory." }
        Write-Host "NSIS installer artifact: $copiedInstaller"
    }
}

function Invoke-ArtifactSigning {
    param([string]$OutputDir)
    $signing = Get-SigningConfig
    if ($signing.Enabled) {
        Write-Step "Signing .exe artifacts with signtool and verifying signatures"
        $exeArtifacts = @(Get-ExeArtifacts -Directory $OutputDir)
        foreach ($exe in $exeArtifacts) {
            Write-Host "Signing: $($exe.FullName)"
            Invoke-SignExe -ExePath $exe.FullName -Config $signing
        }
    } else {
        Write-Host $signing.Reason
    }
}

function Invoke-PackagingMain {
    param(
        [string]$RequestedOutputDir,
        [switch]$SkipFrontendInstall,
        [switch]$StandaloneOnly
    )
    $repoRoot = Resolve-RepoRoot
    $outputDir = Resolve-OutputDirectory -RequestedOutputDir $RequestedOutputDir -RepoRoot $repoRoot
    Initialize-CargoTargetDir -RepoRoot $repoRoot

    $manifestPath = Join-Path $repoRoot "app\Cargo.toml"
    $frontendDir = Join-Path $repoRoot "app\frontend"
    $desktopDir = Join-Path $repoRoot "app\bridge\sweeper-desktop"
    $tauri = Get-TauriConf -RepoRoot $repoRoot
    $product = Get-ProductInfo -Tauri $tauri
    $productName = $product.ProductName
    $version = $product.Version

    Write-Step "Repository root: $repoRoot"
    Write-Step "CARGO_TARGET_DIR: $env:CARGO_TARGET_DIR"
    Write-Step "Output directory: $outputDir"

    Invoke-FrontendStage -SkipFrontendInstall:$SkipFrontendInstall -RepoRoot $repoRoot -FrontendDir $frontendDir

    Write-Step "Building standalone desktop release binary (--locked)"
    Invoke-Checked -FilePath "cargo" -Arguments @("build", "--manifest-path", $manifestPath, "--package", "sweeper-desktop", "--release", "--locked") -ErrorMessage "cargo build (sweeper-desktop release) failed"

    Write-Step "Building daemon + stdio-bridge sidecar release binaries (--locked)"
    Invoke-Checked -FilePath "cargo" -Arguments @("build", "--manifest-path", $manifestPath, "--package", "sweeper-desktop", "--bin", "sweeper-daemon", "--bin", "sweeper-stdio-bridge", "--release", "--locked") -ErrorMessage "cargo build (daemon sidecars release) failed"
    Stage-SidecarBinaries -DesktopDir $desktopDir -ReleaseDir (Join-Path $env:CARGO_TARGET_DIR "release")

    Invoke-NsisBundleStage -StandaloneOnly:$StandaloneOnly -DesktopDir $desktopDir

    Reset-OutputDirectory -OutputDir $outputDir

    $releaseDir = Join-Path $env:CARGO_TARGET_DIR "release"
    $bundleNsisDir = Join-Path $env:CARGO_TARGET_DIR "release\bundle\nsis"
    Copy-StandaloneArtifacts -OutputDir $outputDir -ReleaseDir $releaseDir -ProductName $productName -Version $version
    $installerStage = [pscustomobject]@{
        StandaloneOnly = $StandaloneOnly.IsPresent
        BundleNsisDir  = $bundleNsisDir
        OutputDir      = $outputDir
        ProductName    = $productName
        Version        = $version
    }
    Invoke-InstallerArtifactStage -Stage $installerStage

    Invoke-ArtifactSigning -OutputDir $outputDir

    Write-Step "Generating SHA256SUMS.txt (sorted, LF, UTF-8 without BOM) and verifying"
    $shaPath = Write-Sha256Sums -Directory $outputDir
    Verify-Sha256Sums -Directory $outputDir -ShaPath $shaPath
    Write-Host "SHA256SUMS.txt: $shaPath"
    Write-Host "Packaging completed successfully. Artifacts in: $outputDir"
    exit 0
}

Invoke-PackagingMain -RequestedOutputDir $OutputDir -SkipFrontendInstall:$SkipFrontendInstall -StandaloneOnly:$StandaloneOnly
