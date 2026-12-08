<#
.SYNOPSIS
    Builds the CallCapture Intune package in one go:
    PyInstaller exe -> package folder -> .intunewin

.FOLDER LAYOUT (next to this script)
    callcapture.py
    callcapture_gui.py          (optional - builds the manager GUI too)
    Detect.ps1
    config.json                 (optional - overrides default settings)
    installers\npcap-*-oem.exe
    installers\Wireshark-*x64*.exe

.OUTPUT
    out\CallCapture.intunewin   upload to Intune
    out\Detect.ps1              detection script for the app
    out\CallCaptureGUI.exe      manager tool (if callcapture_gui.py present)
#>
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot

$Pkg  = Join-Path $PSScriptRoot 'package'
$Out  = Join-Path $PSScriptRoot 'out'
$Inst = Join-Path $PSScriptRoot 'installers'
$Tool = Join-Path $PSScriptRoot 'IntuneWinAppUtil.exe'

function Step($m) { Write-Host "`n== $m" -ForegroundColor Cyan }

# ---- Checks ----
Step 'Checking inputs'
foreach ($f in 'callcapture.py', 'Detect.ps1') {
    if (-not (Test-Path $f)) { throw "Missing $f" }
}
$npcap = Get-ChildItem $Inst -Filter 'npcap-*-oem.exe' -ErrorAction SilentlyContinue | Select-Object -First 1
$ws    = Get-ChildItem $Inst -Filter 'Wireshark-*x64*.exe' -ErrorAction SilentlyContinue | Select-Object -First 1
if (-not $npcap) { throw "No npcap-*-oem.exe in $Inst (must be the OEM installer)" }
if (-not $ws)    { throw "No Wireshark-*x64*.exe in $Inst" }

$pyVer = (Select-String -Path callcapture.py -Pattern '^VERSION\s*=\s*"([^"]+)"').Matches[0].Groups[1].Value
$detVer = (Select-String -Path Detect.ps1 -Pattern "^\`$Version\s*=\s*'([^']+)'").Matches[0].Groups[1].Value
if ($pyVer -ne $detVer) { throw "Version mismatch: callcapture.py=$pyVer, Detect.ps1=$detVer" }
Write-Host "Version $pyVer"

# ---- Build exes ----
Step 'Installing build dependencies'
python -m pip install --quiet --upgrade pyinstaller psutil PyQt6
if ($LASTEXITCODE) { throw 'pip install failed' }

Step 'Building CallCapture.exe'
python -m PyInstaller --noconfirm --clean --onefile --noconsole --name CallCapture callcapture.py
if ($LASTEXITCODE) { throw 'PyInstaller failed (CallCapture)' }

$gui = Test-Path 'callcapture_gui.py'
if ($gui) {
    Step 'Building CallCaptureGUI.exe'
    python -m PyInstaller --noconfirm --clean --onefile --noconsole --uac-admin --name CallCaptureGUI callcapture_gui.py
    if ($LASTEXITCODE) { throw 'PyInstaller failed (GUI)' }
}

# ---- Package folder ----
Step 'Assembling package folder'
Remove-Item $Pkg, $Out -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory $Pkg, $Out | Out-Null
Copy-Item 'dist\CallCapture.exe', $npcap.FullName, $ws.FullName $Pkg
foreach ($b in 'install.bat', 'uninstall.bat') { if (Test-Path $b) { Copy-Item $b $Pkg } }
if (Test-Path 'config.json') { Copy-Item 'config.json' $Pkg }
Get-ChildItem $Pkg | ForEach-Object { Write-Host "  $($_.Name)" }

# ---- IntuneWinAppUtil ----
if (-not (Test-Path $Tool)) {
    Step 'Downloading IntuneWinAppUtil.exe'
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    Invoke-WebRequest 'https://github.com/microsoft/Microsoft-Win32-Content-Prep-Tool/raw/master/IntuneWinAppUtil.exe' -OutFile $Tool
}

Step 'Wrapping .intunewin'
& $Tool -c $Pkg -s 'CallCapture.exe' -o $Out -q
if ($LASTEXITCODE) { throw 'IntuneWinAppUtil failed' }

Copy-Item 'Detect.ps1' $Out
if ($gui) { Copy-Item 'dist\CallCaptureGUI.exe' $Out }

# ---- Summary ----
Step "Done - $Out"
Get-ChildItem $Out | ForEach-Object { Write-Host "  $($_.Name)" }
Write-Host @"

Intune  > Apps > Windows > Add > Windows app (Win32)
  App package file : out\CallCapture.intunewin
  Name             : CallCapture $pyVer
  Install command  : install.bat
  Uninstall command: uninstall.bat
  Install behavior : System
  Restart          : No specific action
  Requirements     : x64, Windows 10 22H2+
  Detection        : Custom script > out\Detect.ps1 (32-bit: No, signature check: No)
  Assign           : Required, pilot DEVICE group first
"@ -ForegroundColor Green
