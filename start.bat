@echo off
setlocal EnableExtensions
cd /d "%~dp0"

set "PY_CMD="
if exist "%~dp0.venv\Scripts\python.exe" (
    set "PY_CMD=%~dp0.venv\Scripts\python.exe"
) else if exist "%LocalAppData%\Python\pythoncore-3.14-64\python.exe" (
    set "PY_CMD=%LocalAppData%\Python\pythoncore-3.14-64\python.exe"
) else (
    where py >nul 2>nul && set "PY_CMD=py -3"
)
if not defined PY_CMD (
    where python3 >nul 2>nul && set "PY_CMD=python3"
)
if not defined PY_CMD (
    where python >nul 2>nul && set "PY_CMD=python"
)
if not defined PY_CMD (
    echo [error] Python 3.10+ was not found. Install Python and retry.
    pause
    exit /b 1
)

%PY_CMD% run.py %*
set "EXIT_CODE=%ERRORLEVEL%"
if not "%EXIT_CODE%"=="0" (
    echo.
    echo [error] OSINT exited with code %EXIT_CODE%.
    pause
)
exit /b %EXIT_CODE%
