[CmdletBinding()]
param([ValidateSet('x64','ARM64')][string]$Architecture = 'x64')
$ErrorActionPreference = 'Stop'
$log = Join-Path ([System.IO.Path]::GetTempPath()) 'peerblock-test-build.log'
cmake -S tests -B artifacts/tests -A $Architecture
if ($LASTEXITCODE) { exit $LASTEXITCODE }
cmake --build artifacts/tests --config Release --parallel 2 2>&1 | Tee-Object $log
if ($LASTEXITCODE) {
  Select-String -Path $log -Pattern 'error [A-Z]+[0-9]+' | Select-Object -First 8 | ForEach-Object { Write-Output "::error::$($_.Line)" }
  exit 1
}
ctest --test-dir artifacts/tests -C Release --output-on-failure --no-tests=error
if ($LASTEXITCODE) {
  Get-Content artifacts/tests/Testing/Temporary/LastTest.log | Select-String -Pattern 'failed with|Failed at line' | ForEach-Object { Write-Output "::error::$($_.Line)" }
  exit 1
}
