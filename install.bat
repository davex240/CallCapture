@echo off
REM CallCapture silent install - no prompts, no output. Intune install command: install.bat
REM Must run as SYSTEM/admin; returns the exit code. Log: %SystemRoot%\Temp\CallCapture-Install.log
setlocal
cd /d "%~dp0"

net session >nul 2>&1 || exit /b 1
if not exist "%~dp0CallCapture.exe" exit /b 1

"%~dp0CallCapture.exe" --install --package-dir "%~dp0." >nul 2>&1
exit /b %ERRORLEVEL%
