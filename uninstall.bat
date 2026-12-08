@echo off
REM CallCapture silent uninstall - no prompts, no output. Intune uninstall command: uninstall.bat
REM Must run as SYSTEM/admin; returns the exit code. Wireshark/Npcap are left installed.
setlocal
cd /d "%~dp0"

net session >nul 2>&1 || exit /b 1

set "EXE=%~dp0CallCapture.exe"
set "TMPEXE=%TEMP%\CallCapture-uninstall.exe"
if not exist "%EXE%" (
    if not exist "%ProgramData%\CallCapture\CallCapture.exe" exit /b 0
    copy /y "%ProgramData%\CallCapture\CallCapture.exe" "%TMPEXE%" >nul 2>&1
    set "EXE=%TMPEXE%"
)

"%EXE%" --uninstall >nul 2>&1
set RC=%ERRORLEVEL%
if exist "%TMPEXE%" del /f /q "%TMPEXE%" >nul 2>&1
exit /b %RC%
