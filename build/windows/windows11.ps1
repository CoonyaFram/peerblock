[CmdletBinding()]
param([ValidateSet('all', 'app', 'driver')][string]$Target = 'all')
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$output = Join-Path $root 'artifacts/windows11-x64'

function Build-Target($project, $options) {
    $logOptions = @()
    if ($env:GITHUB_ACTIONS) {
        $errorLog = Join-Path $env:RUNNER_TEMP "peerblock-$Target-errors.txt"
        $logOptions = @("/flp:logfile=$errorLog;errorsonly;verbosity=minimal")
    }
    & msbuild (Join-Path $root $project) /m:2 /nologo /v:minimal /p:Platform=x64 "/p:OutDir=$output/" @options @logOptions
    $code = $LASTEXITCODE
    if ($code -ne 0) {
        if ($env:GITHUB_ACTIONS -and (Test-Path $errorLog)) {
            Get-Content $errorLog | Where-Object { $_ -match 'error [A-Z]+[0-9]+' } |
                Select-Object -Unique -First 12 | ForEach-Object { Write-Output "::error::$($_.Replace('%','%25'))" }
        }
        throw "MSBuild failed for $project ($code)"
    }
}

if ($Target -in 'all', 'app') {
    $installed = Join-Path $root 'artifacts/dependencies'
    & vcpkg install "--x-manifest-root=$PSScriptRoot" "--x-install-root=$installed" --triplet x64-windows-static
    if ($LASTEXITCODE -ne 0) { throw "vcpkg dependency installation failed ($LASTEXITCODE)" }
    $deps = Join-Path $installed 'x64-windows-static'
    Build-Target 'build/windows/PeerBlock.sln'  @("/p:PeerBlockDeps=$deps", '/t:peerblock', '/p:Configuration=Release_(Vista)', '/p:PlatformToolset=v143', '/p:PeerBlockWindows11=true', '/p:WindowsTargetPlatformVersion=10.0.26100.0')
}
if ($Target -in 'all', 'driver') {
    Build-Target 'src/pbfilter/pbfilter-win11.vcxproj' @('/p:Configuration=Release')
}
