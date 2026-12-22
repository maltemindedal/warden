@echo off
:: This wrapper allows Windows users to just type "warden"
:: without needing to type ".ps1"
:: By its full path: cmd looks for a bare name in the current directory, the project, first.
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -ExecutionPolicy Bypass -File "%~dp0warden.ps1" %*
