# PeerBlock for Windows 11 x64

This development branch builds the PeerBlock desktop application and its Windows Filtering Platform driver for Intel and AMD x64 PCs. The driver in development builds requires Microsoft production signing and Windows 11 validation before deployment with Secure Boot and Memory Integrity.

## Build

Install Visual Studio 2022 with Desktop development with C++, the v143 x64 tools, and the matching Windows SDK and Windows Driver Kit 10.0.26100.0 with its Visual Studio extension. From a Developer PowerShell at the repository root, run `./build/windows/windows11.ps1`. Output goes to `artifacts/windows11-x64/`. The Windows 11 x64 workflow packages successful builds under the Actions run's Artifacts section.
