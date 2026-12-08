# Intune custom detection script for CallCapture.exe
# Installed = task exists + exe present + capture tools present + version matches.
# Bump $Version together with VERSION in callcapture.py for each update.
$Version = '1.0.0'
$Root    = 'C:\ProgramData\CallCapture'

$ok = (Get-ScheduledTask -TaskName 'CallCapture' -ErrorAction SilentlyContinue) -and
      (Test-Path "$Root\CallCapture.exe") -and
      (Test-Path 'C:\Program Files\Wireshark\dumpcap.exe') -and
      (Test-Path "$Root\version.txt") -and
      ((Get-Content "$Root\version.txt" -Raw).Trim() -eq $Version)

if ($ok) { Write-Output 'Installed'; exit 0 }
exit 1
