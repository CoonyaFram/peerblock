#Requires -RunAsAdministrator
[CmdletBinding()]
param([Parameter(Mandatory)][ValidateSet('Install','Uninstall')][string]$Action)
$ErrorActionPreference = 'Stop'
$inf = (Resolve-Path "$PSScriptRoot/driver/pbfilter.inf").Path
if (Get-Process -Name peerblock -ErrorAction SilentlyContinue) { throw 'Exit PeerBlock before changing its driver.' }
if ($Action -eq 'Install' -and (Get-AuthenticodeSignature "$PSScriptRoot/driver/pbfilter.cat").Status -ne 'Valid') {
    throw 'A signed driver catalog is required. This development package cannot be installed.'
}
if (-not ('PeerBlockDriverSetup' -as [type])) {
    Add-Type -TypeDefinition @'
using System.Runtime.InteropServices;
public static class PeerBlockDriverSetup {
    [DllImport("newdev.dll", CharSet=CharSet.Unicode, ExactSpelling=true, SetLastError=true)]
    public static extern bool DiInstallDriverW(System.IntPtr window, string inf, uint flags, out bool reboot);
    [DllImport("newdev.dll", CharSet=CharSet.Unicode, ExactSpelling=true, SetLastError=true)]
    public static extern bool DiUninstallDriverW(System.IntPtr window, string inf, uint flags, out bool reboot);
}
'@
}
$reboot = $false
if ($Action -eq 'Install') {
    $ok = [PeerBlockDriverSetup]::DiInstallDriverW([IntPtr]::Zero, $inf, 0, [ref]$reboot)
} else {
    $ok = [PeerBlockDriverSetup]::DiUninstallDriverW([IntPtr]::Zero, $inf, 0, [ref]$reboot)
}
if (!$ok) { throw [ComponentModel.Win32Exception]::new([Runtime.InteropServices.Marshal]::GetLastWin32Error()) }
if ($reboot) { Write-Output 'Restart Windows to complete the change.' }
else { Write-Output "Driver $Action completed." }
