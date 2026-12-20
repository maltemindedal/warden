# Run the real bootstrap in a private directory with a local ZIP and no profile edits.
$ErrorActionPreference = 'Stop'
$root = Join-Path ([IO.Path]::GetTempPath()) ([IO.Path]::GetRandomFileName())
$source = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot '../install.ps1')
$bootstrap = ($source -split '(?m)^\$env:Path =', 2)[0]
if ($bootstrap -eq $source) { throw 'Cannot isolate the uv bootstrap' }
function Invoke-WebRequest {
    param([string]$Uri, [string]$OutFile, [switch]$UseBasicParsing)
    if (!$Uri.EndsWith("/$archive")) { throw "Unexpected asset $Uri" }
    Copy-Item -LiteralPath $fixture -Destination $OutFile
}

New-Item -ItemType Directory -Path $root | Out-Null
try {
    $fixture = Join-Path $root 'fixture.zip'
    $file = Join-Path $root 'uv.exe'
    Set-Content -LiteralPath $file -Value 'test fixture'
    Compress-Archive -LiteralPath $file -DestinationPath $fixture
    $digest = (Get-FileHash -LiteralPath $fixture -Algorithm SHA256).Hash
    $env:PROCESSOR_ARCHITEW6432 = $null
    foreach ($pair in @('AMD64:x86_64', 'ARM64:aarch64', 'x86:i686')) {
        $env:PROCESSOR_ARCHITECTURE, $target = $pair.Split(':')
        $archive = "uv-$target-pc-windows-msvc.zip"
        $pattern = [regex]::Escape($archive) + ':[0-9a-f]{64}'
        if ($bootstrap -notmatch $pattern) { throw "Missing $archive" }
        foreach ($valid in @($false, $true)) {
            $expected = if ($valid) { $digest } else { '0' * 64 }
            $script = Join-Path $root 'bootstrap.ps1'
            Set-Content -LiteralPath $script -Value ($bootstrap -replace $pattern, "$($archive):$expected")
            . $script
            $UvBinPath = Join-Path $root "$target-$valid"
            $exe = Join-Path $UvBinPath 'uv.exe'
            try {
                Install-WardenUv
                if (!$valid) { throw 'Accepted a mismatched archive' }
                if ((Get-Content -LiteralPath $exe) -ne 'test fixture') { throw 'Wrong uv.exe' }
            } catch {
                if ($valid -or $_.Exception.Message -notmatch 'checksum mismatch') { throw }
                if (Test-Path -LiteralPath $exe) { throw 'Installed a mismatched archive' }
            }
            if (Get-ChildItem -LiteralPath $UvBinPath -Directory) { throw 'Temporary files left' }
        }
    }
    Write-Host "Verified matching and mismatched uv archives for three Windows targets."
} finally {
    Remove-Item -LiteralPath $root -Recurse -Force
}
