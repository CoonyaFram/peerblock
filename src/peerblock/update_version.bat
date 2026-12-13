@echo off
setlocal
cd /d "%~dp0"
rem The final imported Subversion revision was 744. Keep upgrades monotonic.
set "DELTA="
for /f %%N in ('git rev-list --count c28322b3a577d57b61440521ce07e928eda5f00c..HEAD') do set "DELTA=%%N"
if not defined DELTA (
  echo Could not read the repository history. Use a full Git clone. 1>&2
  exit /b 1
)
set /a REVISION=744+DELTA
if %REVISION% GTR 65535 exit /b 1
findstr /v /c:"$WCREV$" version.h.in > version_parsed.h
if errorlevel 1 exit /b 1
>>version_parsed.h echo #define PB_VER_BUILDNUM %REVISION%
exit /b 0
