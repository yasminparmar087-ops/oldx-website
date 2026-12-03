@echo off
setlocal
set "WSLENV=A3V_GCLOUD:A3V_SDK_CONFIG:A3V_SYFT:A3V_GRYPE:%WSLENV%"
"%SystemRoot%\System32\wsl.exe" --distribution OLDX-Ubuntu-24.04 --user bajuto-dev --cd /home/bajuto-dev/workspace/oldx-website --exec /bin/bash -c "echo '27124c62dbb9c3b662653a1f3de1d64719e6478aa287e8b602122840284ba325  scripts/step05-a3v-owner-windows.py' | /usr/bin/sha256sum --check --strict && exec /usr/bin/python3 -I -B scripts/step05-a3v-owner-windows.py"
set "RESULT=%ERRORLEVEL%"
if /i not "%~1"=="--no-pause" pause
exit /b %RESULT%
