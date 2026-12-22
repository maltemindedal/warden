[CmdletBinding()]
param(
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$RemainingArgs
)

$ProjectRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$SourcePath = Join-Path $ProjectRoot "src"

# The current directory is the project being scanned, and it is what an empty or relative entry
# means: uv, Python and the modules Warden imports could come from there. C:name is relative too.
$Separator = [IO.Path]::PathSeparator
$Absolute = if ($Separator -eq ';') { '^"?(\\\\|[A-Za-z]:[\\/])' } else { '^/' }
$env:PATH = @("$env:PATH".Split($Separator) | Where-Object { $_ -match $Absolute }) -join $Separator
$env:PYTHONPATH = @(@($SourcePath) + "$env:PYTHONPATH".Split($Separator) | Where-Object { $_ -match $Absolute }) -join $Separator

if ((Get-Command uv -ErrorAction SilentlyContinue) -and (Test-Path (Join-Path $ProjectRoot "pyproject.toml"))) {
    & uv run --project $ProjectRoot warden @RemainingArgs
    exit $LASTEXITCODE
}

foreach ($Name in "python", "python3") {
    $Python = Get-Command $Name -ErrorAction SilentlyContinue
    if ($Python) {
        # -P keeps the current directory, which is the scanned project, off the import path.
        # Python before 3.11 does not have it.
        & $Python.Source -I -c "import sys; sys.exit(sys.version_info < (3, 11))"
        if ($LASTEXITCODE -ne 0) {
            Write-Error "Warden needs Python 3.11 or newer."
            exit 1
        }
        & $Python.Source -P -m warden @RemainingArgs
        exit $LASTEXITCODE
    }
}

Write-Error "Python was not found on PATH."
exit 1