@echo off
setlocal EnableExtensions
set "NoDefaultCurrentDirectoryInExePath=1"
cd /d "%~dp0"
if errorlevel 1 goto :cwd_failed

if exist ".venv\Scripts\python.exe" goto :check_deps

set "BOOTSTRAP_PY="
set "BOOTSTRAP_ARGS="
if exist "%SystemRoot%\py.exe" (
    "%SystemRoot%\py.exe" -3 -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)" >nul 2>&1
    if not errorlevel 1 (
        set "BOOTSTRAP_PY=%SystemRoot%\py.exe"
        set "BOOTSTRAP_ARGS=-3"
    )
)
if defined BOOTSTRAP_PY goto :create_venv

py -3 -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)" >nul 2>&1
if not errorlevel 1 (
    set "BOOTSTRAP_PY=py"
    set "BOOTSTRAP_ARGS=-3"
)
if defined BOOTSTRAP_PY goto :create_venv

python -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)" >nul 2>&1
if not errorlevel 1 set "BOOTSTRAP_PY=python"
if defined BOOTSTRAP_PY goto :create_venv

echo.
echo ============================================================
echo   Python 3.11 or newer is required to run win-sentinel
echo ============================================================
echo.
echo Python 3.11+ was not found on this PC.
echo.
echo To install it:
echo   1. Open https://www.python.org/downloads/ in your browser.
echo   2. Download and run the Python 3.11+ installer for Windows.
echo   3. IMPORTANT: Check the box "Add Python to PATH" on the first screen.
echo   4. Finish the installer, then double-click start.bat again.
echo.
pause
exit /b 1

:cwd_failed
echo.
echo ERROR: Could not switch to the win-sentinel folder (%~dp0).
echo Make sure you extracted win-sentinel to a local drive (not a UNC network path), then try again.
echo.
pause
exit /b 1

:create_venv
echo.
echo ============================================================
echo   win-sentinel - First-Time Setup
echo ============================================================
echo.
echo Creating a local Python environment (.venv) and installing packages...
echo This only happens once and may take a minute.
echo.
"%BOOTSTRAP_PY%" %BOOTSTRAP_ARGS% -m venv ".venv"
if errorlevel 1 goto :venv_failed
if not exist ".venv\Scripts\python.exe" goto :venv_failed
goto :install_deps

:check_deps
.\.venv\Scripts\python.exe -c "import psutil" >nul 2>&1
if not errorlevel 1 goto :check_baseline

:install_deps
echo Installing dependencies from requirements.txt...
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
if errorlevel 1 goto :pip_failed
goto :check_baseline

:venv_failed
echo.
echo ERROR: Could not create the local Python environment (.venv).
echo Make sure this folder is writable and has enough free disk space, then try again.
echo.
pause
exit /b 1

:pip_failed
echo.
echo ERROR: Failed to install required packages from requirements.txt.
echo Check your internet connection or Python installation, then try again.
echo.
pause
exit /b 1

:check_baseline
if exist "data\baseline.json" goto :launch_menu
echo.
echo Creating your initial system baseline (data\baseline.json)...
echo.
.\.venv\Scripts\python.exe -m src.main --init
if errorlevel 1 goto :baseline_failed
goto :launch_menu

:baseline_failed
echo.
echo ERROR: Failed to create the initial baseline (data\baseline.json).
echo Review the message above, then try again.
echo.
pause
exit /b 1

:launch_menu
if not exist "scripts\win_sentinel_menu.ps1" goto :menu_missing
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\win_sentinel_menu.ps1"
exit /b %ERRORLEVEL%

:menu_missing
echo.
echo ERROR: Menu script not found at scripts\win_sentinel_menu.ps1.
echo Make sure you extracted the full win-sentinel folder.
echo.
pause
exit /b 1
