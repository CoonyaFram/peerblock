[CmdletBinding()]
param([ValidateSet('all', 'app', 'driver')][string]$Target = 'all')
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$output = Join-Path $root 'artifacts/windows11-x64'

function Build-Target($project, $options) {
    & msbuild (Join-Path $root $project) /m:2 /nologo /v:minimal /p:Platform=x64 "/p:OutDir=$output/" @options
    if ($LASTEXITCODE -ne 0) { throw "MSBuild failed for $project ($LASTEXITCODE)" }
}

if ($Target -in 'all', 'app') {
    Build-Target 'build/windows/PeerBlock.sln' @('/t:peerblock', '/p:Configuration=Release_(Vista)', '/p:PlatformToolset=v143', '/p:WindowsTargetPlatformVersion=10.0.26100.0')
}
if ($Target -in 'all', 'driver') {
    Build-Target 'src/pbfilter/pbfilter-win11.vcxproj' @('/p:Configuration=Release')
}
