# Warden setup script
Write-Host "Installing Warden..." -ForegroundColor Cyan

$UvBinPath = Join-Path $HOME ".local\bin"

# uv is installed at a pinned version. install.sh pins the same version.
$UvVersion = "0.14.0"

function Install-WardenUv {
    $ErrorActionPreference = 'Stop'
    $assets = @{
        AMD64 = 'uv-x86_64-pc-windows-msvc.zip:4599e5fcab7f4eb1c1524c2ead0a95f825971b5d32015cdc22477193b4b7e27f'
        ARM64 = 'uv-aarch64-pc-windows-msvc.zip:8499027486706f43a068b484e8ff22cc2eafe84d9207da46de848832544ff404'
        x86 = 'uv-i686-pc-windows-msvc.zip:47fc25bc672b9c1616e00fb3503ea22187c0d7503d1aab2d9b8d5c8db835844a'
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
