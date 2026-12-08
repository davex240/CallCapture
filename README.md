# CallCapture

Captures packet headers (no audio) during 8x8 Work calls, then copies a merged `.pcapng` and an RTP loss/jitter summary to `\\SIL-DFS-01\MitelBackupContacts\test results`. Runs silently as SYSTEM through a scheduled task.

## Files
| File | Purpose |
|---|---|
| `callcapture.py` | `CallCapture.exe` — `--install`, `--uninstall`, `--service`, `--detect` |
| `callcapture_gui.py` | `CallCaptureGUI.exe` — status, calls, logs, settings |
| `install.bat` / `uninstall.bat` | Silent Intune install/uninstall commands |
| `Detect.ps1` | Intune custom detection script (checks version) |
| `Build-IntunePackage.ps1` | Builds exes and `out\CallCapture.intunewin` |
| `build.bat` | Builds the exes only |

## Build
Put `npcap-*-oem.exe` and `Wireshark-*x64*.exe` in `installers\`, then run:

```
powershell -ExecutionPolicy Bypass -File Build-IntunePackage.ps1
```

## Intune (Win32 app)
- Install: `install.bat` · Uninstall: `uninstall.bat` · Behaviour: System
- Detection: custom script `Detect.ps1` (32-bit: No, signature check: No)
- Domain Computers need Modify on the destination share (share + NTFS)

## Updating
Bump `VERSION` in `callcapture.py` and `$Version` in `Detect.ps1`, rebuild, upload the new `.intunewin` to the same app.
