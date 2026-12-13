[CmdletBinding()]
param([ValidateSet('all', 'app', 'driver')][string]$Target = 'app')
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
    $archives = Join-Path $root 'artifacts/archives'
    cmake -S "$PSScriptRoot/archives" -B $archives -A x64 "-DCMAKE_PREFIX_PATH=$deps" "-DZLIB_LIBRARY:FILEPATH=$deps/lib/zs.lib"
    if ($LASTEXITCODE) { throw 'Archive configuration failed' }
    cmake --build $archives --config Release --parallel 2
    if ($LASTEXITCODE) { throw 'Archive build failed' }
    cmake --install $archives --config Release --prefix $deps
    if ($LASTEXITCODE) { throw 'Archive install failed' }
    $revision = git -C $root rev-parse HEAD
    if ($revision -notmatch '^[0-9a-f]{40}$') { throw 'Cannot determine source revision.' }
    Build-Target 'build/windows/PeerBlock.sln'  @("/p:PeerBlockRevision=$revision", "/p:PeerBlockDeps=$deps", '/t:peerblock', '/p:Configuration=Release_(Vista)', '/p:PlatformToolset=v143', '/p:PeerBlockWindows11=true', '/p:WindowsTargetPlatformVersion=10.0.26100.0')
    Copy-Item "$deps/share/pbarchives" -Destination $output -Recurse -Force
    Copy-Item "$PSScriptRoot/examples" -Destination $output -Recurse -Force
}
if ($Target -eq 'driver') {
    Build-Target 'src/pbfilter/pbfilter-win11.vcxproj' @('/p:Configuration=Release')
    $kit = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows Kits\Installed Roots').KitsRoot10
    $package = Join-Path $output 'driver'
    New-Item -ItemType Directory -Path $package -Force | Out-Null
    Copy-Item "$output/pbfilter.sys" $package
    $delta = git -C $root rev-list --count c28322b3a577d57b61440521ce07e928eda5f00c..HEAD
    if ($LASTEXITCODE -ne 0) { throw 'Driver version requires full Git history.' }
    $timestamp = git -C $root show -s --format=%ct HEAD
    if ($LASTEXITCODE -ne 0) { throw 'Could not read the commit date.' }
    $date = [DateTimeOffset]::FromUnixTimeSeconds([long]$timestamp).UtcDateTime.ToString('MM/dd/yyyy', [cultureinfo]::InvariantCulture)
    $inf = [IO.File]::ReadAllText("$root/src/pbfilter/pbfilter.inf.in").Replace('@DriverVer@', "$date,1.3.0.$(744 + [int]$delta)")
    [IO.File]::WriteAllText("$package/pbfilter.inf", ($inf -replace "\r?\n","`r`n"), [Text.Encoding]::ASCII)
    & "$kit/Tools/10.0.26100.0/x64/InfVerif.exe" /w "$package/pbfilter.inf"
    if ($LASTEXITCODE -ne 0) { throw "InfVerif failed ($LASTEXITCODE)" }
    & "$kit/bin/10.0.26100.0/x86/Inf2Cat.exe" "/driver:$package" /os:10_CO_X64,10_NI_X64,10_GE_X64
    if ($LASTEXITCODE -ne 0) { throw "Inf2Cat failed ($LASTEXITCODE)" }
}
if ($Target -ne 'driver') {
    Copy-Item "$root/README.md", "$root/license.txt" -Destination $output
}
