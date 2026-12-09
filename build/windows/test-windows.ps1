[CmdletBinding()]
param([ValidateSet('x64','ARM64')][string]$Architecture = 'x64')
$ErrorActionPreference = 'Stop'
$log = Join-Path ([System.IO.Path]::GetTempPath()) 'peerblock-test-build.log'
$exe = if ($Architecture -eq 'x64') { 'artifacts/windows11-x64/peerblock.exe' } else { 'package/peerblock.exe' }
$options = @("-DPEERBLOCK_EXE=$(Join-Path (Get-Location) $exe)")
if ($Architecture -eq 'x64') {
    $deps = Join-Path (Get-Location) 'artifacts/dependencies/x64-windows-static'
    $options += "-DPEERBLOCK_DEPS=$deps", "-DCMAKE_PREFIX_PATH=$deps", "-DZLIB_LIBRARY:FILEPATH=$deps/lib/zs.lib"
}
cmake -S tests -B artifacts/tests -A $Architecture @options 2>&1 | Tee-Object $log
if ($LASTEXITCODE) {
  Get-Content $log | Select-Object -Last 15 | ForEach-Object { Write-Output "::error::$_" }
  exit 1
}
cmake --build artifacts/tests --config Release --parallel 2 2>&1 | Tee-Object $log
if ($LASTEXITCODE) {
  Select-String -Path $log -Pattern 'error [A-Z]+[0-9]+' | Select-Object -First 8 | ForEach-Object { Write-Output "::error::$($_.Line)" }
  exit 1
}
ctest --test-dir artifacts/tests -C Release --output-on-failure --no-tests=error --output-junit results.xml
if ($LASTEXITCODE) {
  $report = Join-Path (Get-Location) 'artifacts/tests/results.xml'
  if (Test-Path $report) {
    [xml]$results = Get-Content -Raw $report
    foreach ($test in $results.testsuite.testcase) {
      if ($test.SelectSingleNode('failure') -or $test.SelectSingleNode('error')) {
        Write-Output "::error::Failed test $($test.name) ($($test.time) s)"
        $output = $test.SelectSingleNode('system-out')
        if ($output) {
          $output.InnerText -split '\r?\n' | Where-Object { $_ } | Select-Object -Last 15 |
            ForEach-Object { Write-Output "::error::$_" }
        }
      }
    }
  } else {
    Get-Content artifacts/tests/Testing/Temporary/LastTestsFailed.log | ForEach-Object { Write-Output "::error::Failed test $_" }
  }
  exit 1
}
if ($env:GITHUB_ACTIONS) {
  [xml]$report = Get-Content -Raw artifacts/tests/results.xml
  $traffic = $report.SelectSingleNode("//testcase[@name='native-wfp-traffic']/system-out")
  if ($traffic -and $traffic.InnerText -match 'WFP fixture:[^\r\n]+') {
    Write-Output "::notice::$($Matches[0])"
  }
}
