# Warden setup script
Write-Host "Installing Warden..." -ForegroundColor Cyan

$UvBinPath = Join-Path $HOME ".local\bin"

# uv is installed at a pinned version. install.sh pins the same version.
$UvVersion = "0.13.15"

function Install-WardenUv {
    $ErrorActionPreference = 'Stop'
    $assets = @{
        AMD64 = 'uv-x86_64-pc-windows-msvc.zip:acd56d3aa1f34368c52f7f5d3230abdf3e17f43247c396c0096821f5219b5c6c'
        ARM64 = 'uv-aarch64-pc-windows-msvc.zip:3992b7145b046670430ef0b7797c6df30072f934c944cc3cd0ef67630eef2055'
        x86 = 'uv-i686-pc-windows-msvc.zip:912222513e08b4a410b07a06228b2d14dd62537737a45195215cda59c0578c68'
    }
    $arch = $env:PROCESSOR_ARCHITECTURE
    if ($env:PROCESSOR_ARCHITEW6432) { $arch = $env:PROCESSOR_ARCHITEW6432 }
    if (!$arch -or !$assets.ContainsKey($arch)) {
        throw "No pinned uv archive for this platform. Install uv first."
    }
    $archive, $expected = $assets[$arch].Split(':')
    $url = "https://github.com/astral-sh/uv/releases/download/$UvVersion/$archive"
    $temp = Join-Path $UvBinPath ([System.IO.Path]::GetRandomFileName())
    New-Item -ItemType Directory -Path $temp | Out-Null
    try {
        $zip = Join-Path $temp 'uv.zip'
        Invoke-WebRequest -UseBasicParsing -Uri $url -OutFile $zip
        if ((Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash -ne $expected) {
            throw "uv archive checksum mismatch. Stopping installation."
        }
        Expand-Archive -LiteralPath $zip -DestinationPath $temp
        [System.IO.File]::Move((Join-Path $temp 'uv.exe'), (Join-Path $UvBinPath 'uv.exe'))
    } finally {
        Remove-Item -LiteralPath $temp -Recurse -Force
    }
}

$env:Path = "$UvBinPath$([IO.Path]::PathSeparator)$env:Path"
if (!(Get-Command uv -CommandType Application -ErrorAction SilentlyContinue)) {
    Write-Host "   -> Installing uv..."
    Install-WardenUv
}

Write-Host "[*] Checking dependency tools..."
if (!(Get-Command trivy -ErrorAction SilentlyContinue)) {
    Write-Host "   -> Installing Trivy..."
    if (Get-Command scoop -ErrorAction SilentlyContinue) {
        scoop install trivy
    } elseif (Get-Command choco -ErrorAction SilentlyContinue) {
        choco install trivy -y
    } else {
        Write-Warning "Neither Scoop nor Chocolatey found. Please install Trivy manually: https://trivy.dev"
    }
}

if (!(Get-Command gitleaks -ErrorAction SilentlyContinue)) {
    Write-Host "   -> Installing Gitleaks..."
    if (Get-Command scoop -ErrorAction SilentlyContinue) {
        scoop install gitleaks
    } elseif (Get-Command choco -ErrorAction SilentlyContinue) {
        choco install gitleaks -y
    } else {
        Write-Warning "Neither Scoop nor Chocolatey found. Please install Gitleaks manually: https://github.com/gitleaks/gitleaks"
    }
}

Write-Host "[*] Installing Warden with uv..."
uv python install 3.11
$Overrides = Join-Path $PSScriptRoot "uv-tool-overrides.txt"
uv tool install --force --python 3.11 --overrides $Overrides -e $PSScriptRoot
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$CurrentPath = [Environment]::GetEnvironmentVariable("Path", "User")
if ($CurrentPath -notlike "*$UvBinPath*") {
    Write-Host "[*] Adding '$UvBinPath' to your User PATH..."
    [Environment]::SetEnvironmentVariable("Path", "$CurrentPath;$UvBinPath", "User")
    Write-Host "Added. Restart your terminal to use the command 'warden'." -ForegroundColor Green
} else {
    Write-Host "uv tool bin directory is already on your PATH." -ForegroundColor Green
}
