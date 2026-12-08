@echo off
REM Builds CallCapture.exe (headless, for Intune) and CallCaptureGUI.exe (manager, runs as admin)
cd /d "%~dp0"
python -m pip install --upgrade pyinstaller psutil PyQt6 || goto :err

python -m PyInstaller --noconfirm --clean --onefile --noconsole --name CallCapture callcapture.py || goto :err
python -m PyInstaller --noconfirm --clean --onefile --noconsole --uac-admin --name CallCaptureGUI callcapture_gui.py || goto :err

echo.
echo Done. Output in dist\
echo   dist\CallCapture.exe     - copy into the Intune package folder
echo   dist\CallCaptureGUI.exe  - manager tool
goto :eof

:err
echo Build failed.
exit /b 1
