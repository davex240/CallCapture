"""
CallCapture - captures packet headers during 8x8 Work calls.

One exe does everything Intune and the scheduled task need:

  CallCapture.exe --install     Install Npcap/Wireshark if missing (from the package folder),
                                copy itself to C:\\ProgramData\\CallCapture, register + start the task
  CallCapture.exe --uninstall   Stop and remove the task and C:\\ProgramData\\CallCapture
  CallCapture.exe --service     The capture loop (run by the scheduled task as SYSTEM)
  CallCapture.exe --detect      Prints 'Installed' and exits 0 if installed at this version

How it works:
  - dumpcap runs continuously into a 1-hour ring buffer of 10-second files,
    truncated to 128 bytes per packet (headers only - no audio is stored).
  - Each finished slice is checked for UDP traffic on ports owned by the 8x8 Work process.
  - When the call goes quiet, the slices are merged into one .pcapng, tshark produces an
    RTP stream summary (lost packets, jitter, max delta), and both are copied to the share.

Requires Wireshark (dumpcap, tshark, mergecap) + Npcap. Runs as SYSTEM.
"""
import argparse
import csv
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timedelta
from pathlib import Path
from xml.sax.saxutils import escape

import psutil

VERSION = "1.0.0"          # bump this AND the version in Detect.ps1 for each Intune update
TASK_NAME = "CallCapture"
EXE_NAME = "CallCapture.exe"

WS_DIR = Path(r"C:\Program Files\Wireshark")
DUMPCAP = WS_DIR / "dumpcap.exe"
TSHARK = WS_DIR / "tshark.exe"
MERGECAP = WS_DIR / "mergecap.exe"
WIRESHARK = WS_DIR / "Wireshark.exe"

ROOT = Path(r"C:\ProgramData\CallCapture")
RING_DIR = ROOT / "ring"
CALLS_DIR = ROOT / "calls"
LOG_FILE = ROOT / "callcapture.log"
CONFIG_FILE = ROOT / "config.json"
VERSION_FILE = ROOT / "version.txt"
INSTALLED_EXE = ROOT / EXE_NAME
INSTALLED_SCRIPT = ROOT / "callcapture.py"     # only used when run as .py (testing)
INSTALL_LOG = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "Temp" / "CallCapture-Install.log"

DEFAULTS = {
    "dest_share": r"\\SIL-DFS-01\MitelBackupContacts\test results",
    "proc_pattern": "8x8",   # 8x8 Work process name contains this
    "snaplen": 128,          # bytes kept per packet: Eth+IP+UDP+RTP headers, no payload
    "slice_sec": 10,         # ring buffer file length
    "ring_files": 360,       # 360 x 10s = 1 hour of history
    "active_pkts": 300,      # packets per slice on 8x8 ports to count as "in call"
    "end_slices": 2,         # quiet slices before the call is considered over
    "keep_days": 14,         # local copies of call captures
    "capture_filter": "(udp and not port 53 and not port 5353 and not port 137 "
                      "and not port 138 and not port 1900) or icmp",
}

NO_WINDOW = 0x08000000 if os.name == "nt" else 0

# Windowed PyInstaller builds have no stdout/stderr
if sys.stdout is None:
    sys.stdout = open(os.devnull, "w")
if sys.stderr is None:
    sys.stderr = open(os.devnull, "w")


# ---------------- Helpers ----------------
def log(msg, path=None):
    path = Path(path or LOG_FILE)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "a", encoding="utf-8") as f:
            f.write(f"{datetime.now():%Y-%m-%d %H:%M:%S}  {msg}\n")
    except OSError:
        pass


def run(cmd, timeout=None):
    return subprocess.run(cmd, capture_output=True, text=True, errors="replace",
                          timeout=timeout, creationflags=NO_WINDOW)


def powershell(command, timeout=60):
    r = run(["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
             "-Command", command], timeout)
    return r.stdout.strip()


def load_config():
    cfg = dict(DEFAULTS)
    try:
        cfg.update(json.loads(CONFIG_FILE.read_text(encoding="utf-8")))
    except (OSError, ValueError):
        pass
    return cfg


def save_config(cfg):
    ROOT.mkdir(parents=True, exist_ok=True)
    CONFIG_FILE.write_text(json.dumps(cfg, indent=2), encoding="utf-8")


# ---------------- Status ----------------
def task_state():
    """None if the task doesn't exist, else its status text (Running/Ready/...)."""
    r = run(["schtasks", "/Query", "/TN", TASK_NAME, "/FO", "CSV", "/NH"])
    if r.returncode != 0:
        return None
    rows = list(csv.reader(io.StringIO(r.stdout.strip())))
    return rows[0][2] if rows and len(rows[0]) > 2 else "Unknown"


def npcap_installed():
    try:
        psutil.win_service_get("npcap")
        return True
    except Exception:
        return False


def installed_version():
    try:
        return VERSION_FILE.read_text().strip()
    except OSError:
        return None


def is_installed():
    return (task_state() is not None
            and (INSTALLED_EXE.exists() or INSTALLED_SCRIPT.exists())
            and DUMPCAP.exists())


def capture_processes():
    """The installed CallCapture service process(es) and the dumpcap they run."""
    skip = {os.getpid(), os.getppid()}
    exe_path = str(INSTALLED_EXE).lower()
    script = str(INSTALLED_SCRIPT).lower()
    ring = str(RING_DIR).lower()
    found = []
    for p in psutil.process_iter(["name", "exe", "cmdline"]):
        try:
            if p.pid in skip:
                continue
            name = (p.info["name"] or "").lower()
            exe = (p.info["exe"] or "").lower()
            cmd = " ".join(p.info["cmdline"] or []).lower()
            if (exe == exe_path
                    or (name == EXE_NAME.lower() and not exe)      # can't read path - assume ours
                    or (name.startswith("python") and script in cmd)
                    or (name == "dumpcap.exe" and ring in cmd)):
                found.append(p)
        except (psutil.Error, OSError):
            continue
    for p in list(found):
        try:
            found.extend(c for c in p.children(recursive=True) if c not in found)
        except psutil.Error:
            pass
    return found


def status():
    procs = capture_processes()
    names = set()
    for p in procs:
        try:
            names.add(p.name().lower())
        except psutil.Error:
            pass
    return {
        "npcap": npcap_installed(),
        "wireshark": DUMPCAP.exists(),
        "task": task_state(),
        "service": any(n != "dumpcap.exe" for n in names),
        "dumpcap": "dumpcap.exe" in names,
        "version": installed_version(),
        "in_call": CALLS_DIR.exists() and any(CALLS_DIR.glob("_inprogress_*")),
    }


def stop_capture():
    run(["schtasks", "/End", "/TN", TASK_NAME])
    procs = capture_processes()
    for p in procs:
        try:
            p.kill()
        except psutil.Error:
            pass
    psutil.wait_procs(procs, timeout=10)


def start_task():
    return run(["schtasks", "/Run", "/TN", TASK_NAME]).returncode == 0


# ---------------- Install / uninstall ----------------
TASK_XML = """<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>CallCapture - 8x8 call packet capture</Description></RegistrationInfo>
  <Triggers><BootTrigger><Enabled>true</Enabled></BootTrigger></Triggers>
  <Principals>
    <Principal id="Author"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings><StopOnIdleEnd>false</StopOnIdleEnd><RestartOnIdle>false</RestartOnIdle></IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>7</Priority>
    <RestartOnFailure><Interval>PT1M</Interval><Count>999</Count></RestartOnFailure>
  </Settings>
  <Actions Context="Author">
    <Exec><Command>{command}</Command><Arguments>{arguments}</Arguments></Exec>
  </Actions>
</Task>
"""


def register_task(command, arguments):
    xml = TASK_XML.format(command=escape(command), arguments=escape(arguments))
    with tempfile.NamedTemporaryFile("w", suffix=".xml", delete=False, encoding="utf-16") as f:
        f.write(xml)
        tmp = f.name
    try:
        r = run(["schtasks", "/Create", "/TN", TASK_NAME, "/XML", tmp, "/F"])
    finally:
        os.remove(tmp)
    if r.returncode != 0:
        raise RuntimeError(f"schtasks /Create failed: {(r.stderr or r.stdout).strip()}")
    start_task()


def _run_installer(pkg_dir, pattern, args, label):
    found = sorted(Path(pkg_dir).glob(pattern))
    if not found:
        log(f"{label} not installed and no {pattern} in package", INSTALL_LOG)
        return False
    log(f"Installing {found[0].name}", INSTALL_LOG)
    rc = subprocess.run([str(found[0])] + args, creationflags=NO_WINDOW).returncode
    if rc != 0:
        log(f"{label} install failed: {rc}", INSTALL_LOG)
        return False
    return True


def _copy_retry(src, dst, tries=10):
    for i in range(tries):
        try:
            shutil.copy2(src, dst)
            return
        except PermissionError:
            if i == tries - 1:
                raise
            time.sleep(1)


def install(pkg_dir):
    pkg_dir = Path(pkg_dir)
    log(f"--- Install start (v{VERSION}) ---", INSTALL_LOG)
    try:
        # Npcap (free Npcap cannot install silently - needs the OEM installer)
        if not npcap_installed():
            interactive = not os.environ.get("USERNAME", "").endswith("$")   # SYSTEM ends in $
            free = [p for p in sorted(pkg_dir.glob("npcap-*.exe")) if "oem" not in p.name.lower()]
            if list(pkg_dir.glob("npcap-*-oem.exe")):
                if not _run_installer(pkg_dir, "npcap-*-oem.exe",
                                      ["/S", "/winpcap_mode=no", "/loopback_support=no"], "Npcap"):
                    return 1
            elif interactive and free:
                # Manual install: run the free installer with its normal window
                log(f"Running {free[0].name} interactively", INSTALL_LOG)
                subprocess.run([str(free[0])])
                if not npcap_installed():
                    log("Npcap was not installed", INSTALL_LOG)
                    return 1
            else:
                log("Npcap not installed and no npcap-*-oem.exe in package"
                    + ("" if interactive else " (free Npcap can't install as SYSTEM)"), INSTALL_LOG)
                return 1
        # Wireshark (for dumpcap / tshark / mergecap)
        if not DUMPCAP.exists() and not _run_installer(
                pkg_dir, "Wireshark-*x64*.exe", ["/S", "/desktopicon=no", "/quicklaunchicon=no"], "Wireshark"):
            return 1

        stop_capture()   # upgrade case
        for d in (ROOT, RING_DIR, CALLS_DIR):
            d.mkdir(parents=True, exist_ok=True)

        if getattr(sys, "frozen", False):
            src = Path(sys.executable)
            if src.resolve() != INSTALLED_EXE.resolve():
                _copy_retry(src, INSTALLED_EXE)
            command, arguments = str(INSTALLED_EXE), "--service"
        else:
            _copy_retry(Path(__file__), INSTALLED_SCRIPT)
            pyw = Path(sys.executable).with_name("pythonw.exe")
            command = str(pyw if pyw.exists() else Path(sys.executable))
            arguments = f'"{INSTALLED_SCRIPT}" --service'

        pkg_cfg = pkg_dir / "config.json"     # optional per-package settings override
        if pkg_cfg.exists():
            shutil.copy2(pkg_cfg, CONFIG_FILE)
        VERSION_FILE.write_text(VERSION)

        register_task(command, arguments)
        if task_state() is None:
            log("Scheduled task was not created", INSTALL_LOG)
            return 1
        log("--- Install complete ---", INSTALL_LOG)
        return 0
    except Exception as e:
        log(f"ERROR: {e}", INSTALL_LOG)
        return 1


def uninstall():
    """Removes the task and C:\\ProgramData\\CallCapture. Wireshark/Npcap are left installed."""
    log("--- Uninstall start ---", INSTALL_LOG)
    stop_capture()
    if task_state() is not None:
        run(["schtasks", "/Delete", "/TN", TASK_NAME, "/F"])
        log("Task removed", INSTALL_LOG)
    time.sleep(3)
    shutil.rmtree(ROOT, ignore_errors=True)
    log(f"Could not fully remove {ROOT}" if ROOT.exists() else f"{ROOT} removed", INSTALL_LOG)
    log("--- Uninstall complete ---", INSTALL_LOG)
    return 0


# ---------------- Capture service ----------------
PS_DEFAULT_ROUTE_GUID = (
    "$r = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | "
    "Sort-Object { $_.RouteMetric + (Get-NetIPInterface -InterfaceIndex $_.ifIndex -AddressFamily IPv4).InterfaceMetric } | "
    "Select-Object -First 1; if ($r) { (Get-NetAdapter -InterfaceIndex $r.ifIndex).InterfaceGuid }"
)


class CaptureService:
    def __init__(self, cfg):
        self.cfg = cfg
        self.port_seen = {}     # local UDP port -> last time it was owned by 8x8
        self.dump = None

    # --- capture ---
    def capture_interface(self):
        guid = powershell(PS_DEFAULT_ROUTE_GUID)
        if not guid:
            raise RuntimeError("No default route found")
        return rf"\Device\NPF_{guid}"

    def start_ring(self):
        for f in RING_DIR.glob("*.pcapng"):
            try:
                f.unlink()
            except OSError:
                pass
        iface = self.capture_interface()
        log(f"Starting dumpcap on {iface}")
        c = self.cfg
        self.dump = subprocess.Popen(
            [str(DUMPCAP), "-q", "-i", iface, "-s", str(c["snaplen"]), "-f", c["capture_filter"],
             "-b", f"duration:{c['slice_sec']}", "-b", f"files:{c['ring_files']}",
             "-w", str(RING_DIR / "ring.pcapng")],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=NO_WINDOW)

    def start_ring_retry(self):
        while True:
            try:
                self.start_ring()
                return
            except Exception as e:
                log(f"Could not start capture: {e} - retrying in 30s")
                time.sleep(30)

    # --- 8x8 port tracking ---
    def update_ports(self):
        pat = self.cfg["proc_pattern"].lower()
        pids = {p.pid for p in psutil.process_iter(["name"]) if pat in (p.info["name"] or "").lower()}
        now = datetime.now()
        if pids:
            for c in psutil.net_connections(kind="udp"):
                if c.pid in pids and c.laddr:
                    self.port_seen[c.laddr.port] = now
        cutoff = now - timedelta(minutes=5)
        for k in [k for k, t in self.port_seen.items() if t < cutoff]:
            del self.port_seen[k]

    def slice_packets(self, path):
        if not self.port_seen:
            return 0
        r = run([str(TSHARK), "-n", "-r", str(path), "-Y", "udp && !icmp",
                 "-T", "fields", "-e", "udp.srcport", "-e", "udp.dstport"], timeout=120)
        n = 0
        for line in r.stdout.splitlines():
            parts = line.split("\t")
            if len(parts) < 2:
                continue
            try:
                s, d = int(parts[0]), int(parts[1])
            except ValueError:
                continue
            if s in self.port_seen or d in self.port_seen:
                n += 1
        return n

    @staticmethod
    def slice_start(path):
        # ring_00012_20261012143600.pcapng -> start time of that slice
        return datetime.strptime(Path(path).stem.split("_")[2], "%Y%m%d%H%M%S")

    # --- finish a call ---
    def complete_call(self, call):
        end = datetime.now()
        user = powershell("(Get-CimInstance Win32_ComputerSystem).UserName")   # DOMAIN\userid
        user_id = user.split("\\")[-1] if user else "nouser"
        name = f"{user_id}_{call['start']:%Y-%m-%d_%H%M%S}.pcapng"
        out = CALLS_DIR / name
        slices = sorted(call["dir"].glob("*.pcapng"))

        run([str(MERGECAP), "-w", str(out)] + [str(s) for s in slices], timeout=600)
        shutil.rmtree(call["dir"], ignore_errors=True)
        if not out.exists():
            log(f"mergecap failed for {name}")
            return

        summary = run([str(TSHARK), "-n", "-r", str(out), "--enable-heuristic", "rtp_udp",
                       "-q", "-z", "rtp,streams"], timeout=600).stdout
        mins = round((end - call["start"]).total_seconds() / 60, 1)
        log(f"Call ended: {name} ({mins} min, {out.stat().st_size / 1048576:.2f} MB)")

        # RTP loss/jitter summary alongside the capture
        txt = out.with_suffix(".txt")
        txt.write_text(
            f"User:     {user}\n"
            f"Computer: {os.environ.get('COMPUTERNAME', '')}\n"
            f"Start:    {call['start']:%Y-%m-%d %H:%M:%S}\n"
            f"End:      {end:%Y-%m-%d %H:%M:%S}\n"
            f"Duration: {mins} min\n\n"
            f"{summary}",
            encoding="utf-8")

        dest = Path(self.cfg["dest_share"])
        try:
            for f in (out, txt):
                shutil.copy2(f, dest / f.name)
            log(f"Copied {name} to {dest}")
        except OSError as e:
            log(f"Copy to share failed for {name}: {e}")

    # --- main loop ---
    def loop(self):
        c = self.cfg
        self.start_ring_retry()
        processed = set()
        call = None
        prev_file = None
        last_clean = datetime.now()

        while True:
            try:
                if self.dump.poll() is not None:
                    log(f"dumpcap exited (code {self.dump.returncode}), restarting")
                    time.sleep(5)
                    self.start_ring_retry()
                    processed.clear()
                    prev_file = None
                    continue

                self.update_ports()

                files = sorted(RING_DIR.glob("ring_*.pcapng"), key=lambda p: p.name)
                done = files[:-1]       # newest slice is still being written

                for f in done:
                    if f.name in processed:
                        continue
                    processed.add(f.name)

                    active = self.slice_packets(f) >= c["active_pkts"]

                    if active and not call:
                        d = CALLS_DIR / f"_inprogress_{datetime.now():%Y%m%d%H%M%S}"
                        d.mkdir(parents=True, exist_ok=True)
                        start = self.slice_start(f)
                        if prev_file and prev_file.exists():      # include the slice before, catches call setup
                            shutil.copy2(prev_file, d)
                            start = self.slice_start(prev_file)
                        call = {"start": start, "dir": d, "quiet": 0}
                        log("Call detected")

                    if call:
                        shutil.copy2(f, call["dir"])              # copy out before the ring overwrites it
                        if active:
                            call["quiet"] = 0
                        else:
                            call["quiet"] += 1
                            if call["quiet"] >= c["end_slices"]:
                                self.complete_call(call)
                                call = None
                    prev_file = f

                # forget slices the ring has already deleted
                names = {f.name for f in files}
                processed &= names

                if (datetime.now() - last_clean).total_seconds() >= 1800:
                    cutoff = time.time() - c["keep_days"] * 86400
                    for f in CALLS_DIR.glob("*.pcapng"):
                        try:
                            if f.stat().st_mtime < cutoff:
                                f.unlink()
                        except OSError:
                            pass
                    last_clean = datetime.now()
            except Exception as e:
                log(f"Loop error: {e}")
            time.sleep(2)


def run_service():
    for d in (ROOT, RING_DIR, CALLS_DIR):
        d.mkdir(parents=True, exist_ok=True)
    log(f"CallCapture {VERSION} starting")
    CaptureService(load_config()).loop()


# ---------------- CLI ----------------
def default_package_dir():
    if getattr(sys, "frozen", False):
        return Path(sys.executable).parent
    return Path(__file__).parent


def main():
    ap = argparse.ArgumentParser(description="CallCapture - 8x8 call packet capture")
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--install", action="store_true", help="install and start the capture task")
    g.add_argument("--uninstall", action="store_true", help="remove the capture task and files")
    g.add_argument("--service", action="store_true", help="run the capture loop (used by the task)")
    g.add_argument("--detect", action="store_true", help="exit 0 if installed at this version")
    g.add_argument("--version", action="store_true", help="print the version")
    ap.add_argument("--package-dir", help="folder holding the Npcap/Wireshark installers "
                                          "(default: this exe's folder)")
    a = ap.parse_args()

    if a.install:
        sys.exit(install(a.package_dir or default_package_dir()))
    if a.uninstall:
        sys.exit(uninstall())
    if a.service:
        run_service()
    if a.detect:
        ok = is_installed() and installed_version() == VERSION
        if ok:
            print("Installed")
        sys.exit(0 if ok else 1)
    if a.version:
        print(VERSION)


if __name__ == "__main__":
    main()
