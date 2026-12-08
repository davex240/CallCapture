"""
CallCapture Manager - PyQt6 front end for CallCapture.

Install/uninstall/start/stop the capture task, check status, browse captured
calls (local or on the share), read the logs and edit settings.
Needs to run as administrator (the built exe requests it).
"""
import ctypes
import os
import subprocess
import sys
from pathlib import Path

from PyQt6.QtCore import Qt, QThread, QTimer, pyqtSignal
from PyQt6.QtGui import QFont
from PyQt6.QtWidgets import (
    QApplication, QCheckBox, QComboBox, QFileDialog, QFormLayout, QGridLayout, QGroupBox,
    QHBoxLayout, QHeaderView, QLabel, QLineEdit, QMainWindow, QMessageBox, QPlainTextEdit,
    QPushButton, QSpinBox, QSplitter, QTableWidget, QTableWidgetItem, QTabWidget,
    QVBoxLayout, QWidget,
)

import callcapture as core

MONO = QFont("Consolas", 9)
GREEN, RED, AMBER = "#2e9d4f", "#c0392b", "#d68910"
NO_WINDOW = core.NO_WINDOW


def is_admin():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def tail(path, lines=2000):
    try:
        text = Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return f"(no log at {path})"
    return "\n".join(text.splitlines()[-lines:])


class Worker(QThread):
    """Runs fn() off the UI thread; emits the result (or the exception)."""
    finished_with = pyqtSignal(object)

    def __init__(self, fn, parent=None):
        super().__init__(parent)
        self.fn = fn

    def run(self):
        try:
            res = self.fn()
        except Exception as e:
            res = e
        self.finished_with.emit(res)


# ---------------- Status tab ----------------
class StatusTab(QWidget):
    def __init__(self):
        super().__init__()
        self.workers = set()
        v = QVBoxLayout(self)

        box = QGroupBox("Status")
        grid = QGridLayout(box)
        self.fields = {}
        rows = [("npcap", "Npcap"), ("wireshark", "Wireshark"), ("task", "Scheduled task"),
                ("service", "Capture service"), ("dumpcap", "dumpcap"), ("version", "Installed version"),
                ("in_call", "Call in progress")]
        for i, (key, label) in enumerate(rows):
            grid.addWidget(QLabel(label + ":"), i, 0)
            val = QLabel("…")
            val.setTextFormat(Qt.TextFormat.RichText)
            grid.addWidget(val, i, 1)
            self.fields[key] = val
        grid.setColumnStretch(1, 1)
        v.addWidget(box)

        pkg = QGroupBox("Install / update")
        h = QHBoxLayout(pkg)
        h.addWidget(QLabel("Package folder:"))
        self.pkg_dir = QLineEdit(str(core.default_package_dir()))
        self.pkg_dir.setToolTip("Folder containing CallCapture.exe and the Npcap OEM / Wireshark installers")
        h.addWidget(self.pkg_dir, 1)
        b = QPushButton("Browse…")
        b.clicked.connect(self.browse)
        h.addWidget(b)
        v.addWidget(pkg)

        btns = QHBoxLayout()
        self.buttons = []
        for text, fn, tip in [
            ("Install / Update", self.do_install, "Run CallCapture.exe --install from the package folder"),
            ("Uninstall", self.do_uninstall, "Remove the task and C:\\ProgramData\\CallCapture"),
            ("Start", self.do_start, "Start the scheduled task"),
            ("Stop", self.do_stop, "Stop capture (restarts at next boot)"),
            ("Refresh", self.refresh, ""),
        ]:
            b = QPushButton(text)
            b.setToolTip(tip)
            b.clicked.connect(fn)
            btns.addWidget(b)
            self.buttons.append(b)
        btns.addStretch()
        v.addLayout(btns)

        v.addWidget(QLabel("Install log:"))
        self.output = QPlainTextEdit(readOnly=True)
        self.output.setFont(MONO)
        v.addWidget(self.output, 1)

        self.timer = QTimer(self, interval=5000, timeout=self.refresh)
        self.timer.start()
        self.refreshing = False
        self.refresh()
        self.show_install_log()

    # --- helpers ---
    def run_bg(self, fn, done):
        w = Worker(fn, self)
        self.workers.add(w)
        w.finished_with.connect(done)
        w.finished.connect(lambda: self.workers.discard(w))
        w.start()

    def busy(self, on):
        for b in self.buttons:
            b.setEnabled(not on)
        QApplication.setOverrideCursor(Qt.CursorShape.WaitCursor) if on else QApplication.restoreOverrideCursor()

    def show_install_log(self):
        self.output.setPlainText(tail(core.INSTALL_LOG, 300))
        self.output.verticalScrollBar().setValue(self.output.verticalScrollBar().maximum())

    def browse(self):
        d = QFileDialog.getExistingDirectory(self, "Package folder", self.pkg_dir.text())
        if d:
            self.pkg_dir.setText(d)

    # --- status ---
    def refresh(self):
        if self.refreshing:
            return
        self.refreshing = True
        self.run_bg(core.status, self.show_status)

    def show_status(self, s):
        self.refreshing = False
        if isinstance(s, Exception):
            return

        def dot(ok, text, warn=False):
            colour = AMBER if warn else (GREEN if ok else RED)
            return f'<span style="color:{colour}">●</span> {text}'

        f = self.fields
        f["npcap"].setText(dot(s["npcap"], "Installed" if s["npcap"] else "Not installed"))
        f["wireshark"].setText(dot(s["wireshark"], "Installed" if s["wireshark"] else "Not installed"))
        f["task"].setText(dot(s["task"] is not None, s["task"] or "Not registered"))
        f["service"].setText(dot(s["service"], "Running" if s["service"] else "Not running"))
        f["dumpcap"].setText(dot(s["dumpcap"], "Capturing" if s["dumpcap"] else "Not running"))
        ver = s["version"]
        f["version"].setText(dot(ver == core.VERSION, ver or "None", warn=bool(ver) and ver != core.VERSION)
                             + (f" (this tool: {core.VERSION})" if ver != core.VERSION else ""))
        f["in_call"].setText(dot(True, "Yes", warn=True) if s["in_call"] else "No")

    # --- actions ---
    def do_install(self):
        folder = Path(self.pkg_dir.text())
        exe = folder / core.EXE_NAME
        if exe.exists():
            cmd = [str(exe), "--install", "--package-dir", str(folder)]
        elif not getattr(sys, "frozen", False):
            cmd = [sys.executable, str(Path(core.__file__)), "--install", "--package-dir", str(folder)]
        else:
            QMessageBox.warning(self, "Install", f"{core.EXE_NAME} not found in:\n{folder}")
            return
        self.busy(True)
        self.run_bg(lambda: subprocess.run(cmd, creationflags=NO_WINDOW).returncode, self.install_done)

    def install_done(self, rc):
        self.busy(False)
        self.show_install_log()
        self.refresh()
        if isinstance(rc, Exception) or rc != 0:
            QMessageBox.warning(self, "Install", f"Install failed ({rc}). See the install log below.")

    def do_uninstall(self):
        if QMessageBox.question(self, "Uninstall",
                                "Remove the CallCapture task and C:\\ProgramData\\CallCapture?\n"
                                "Local call captures will be deleted. Wireshark/Npcap stay installed."
                                ) != QMessageBox.StandardButton.Yes:
            return
        self.busy(True)
        self.run_bg(core.uninstall, self.op_done)

    def do_start(self):
        if core.task_state() is None:
            QMessageBox.information(self, "Start", "The task isn't installed.")
            return
        core.start_task()
        QTimer.singleShot(1500, self.refresh)

    def do_stop(self):
        self.busy(True)
        self.run_bg(core.stop_capture, self.op_done)

    def op_done(self, res):
        self.busy(False)
        self.show_install_log()
        self.refresh()
        if isinstance(res, Exception):
            QMessageBox.warning(self, "Error", str(res))


# ---------------- Calls tab ----------------
def read_header(txt):
    info = {}
    try:
        for line in Path(txt).read_text(encoding="utf-8-sig", errors="replace").splitlines()[:6]:
            if ":" in line:
                k, v = line.split(":", 1)
                info[k.strip()] = v.strip()
    except OSError:
        pass
    return info


def list_calls(folder):
    rows = []
    for f in Path(folder).glob("*.pcapng"):
        h = read_header(f.with_suffix(".txt"))
        rows.append({"path": f, "user": h.get("User", ""), "computer": h.get("Computer", ""),
                     "start": h.get("Start", ""), "duration": h.get("Duration", ""),
                     "size": f.stat().st_size / 1048576})
    rows.sort(key=lambda r: r["path"].stat().st_mtime, reverse=True)
    return rows


class CallsTab(QWidget):
    COLS = ["File", "User", "Computer", "Start", "Duration", "Size (MB)"]

    def __init__(self):
        super().__init__()
        self.worker = None
        v = QVBoxLayout(self)

        top = QHBoxLayout()
        top.addWidget(QLabel("Source:"))
        self.source = QComboBox()
        self.source.addItem("This PC", str(core.CALLS_DIR))
        self.source.addItem("Share", core.load_config()["dest_share"])
        self.source.currentIndexChanged.connect(self.refresh)
        top.addWidget(self.source)
        self.path_label = QLabel()
        top.addWidget(self.path_label, 1)
        for text, fn in [("Refresh", self.refresh), ("Open in Wireshark", self.open_wireshark),
                         ("Open folder", self.open_folder)]:
            b = QPushButton(text)
            b.clicked.connect(fn)
            top.addWidget(b)
        v.addLayout(top)

        split = QSplitter(Qt.Orientation.Vertical)
        self.table = QTableWidget(0, len(self.COLS))
        self.table.setHorizontalHeaderLabels(self.COLS)
        self.table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        self.table.verticalHeader().setVisible(False)
        self.table.itemSelectionChanged.connect(self.show_summary)
        self.table.doubleClicked.connect(self.open_wireshark)
        split.addWidget(self.table)
        self.summary = QPlainTextEdit(readOnly=True)
        self.summary.setFont(MONO)
        split.addWidget(self.summary)
        split.setSizes([350, 250])
        v.addWidget(split, 1)

    def set_share(self, share):
        self.source.setItemData(1, share)

    def refresh(self):
        if self.worker and self.worker.isRunning():
            return
        folder = self.source.currentData()
        self.path_label.setText(folder)
        self.table.setRowCount(0)
        self.summary.clear()
        self.worker = Worker(lambda: list_calls(folder), self)
        self.worker.finished_with.connect(self.fill)
        self.worker.start()

    def fill(self, rows):
        if isinstance(rows, Exception):
            self.summary.setPlainText(f"Could not read folder: {rows}")
            return
        self.table.setSortingEnabled(False)
        self.table.setRowCount(len(rows))
        for i, r in enumerate(rows):
            vals = [r["path"].name, r["user"], r["computer"], r["start"], r["duration"], f"{r['size']:.2f}"]
            for c, val in enumerate(vals):
                item = QTableWidgetItem(val)
                if c == 0:
                    item.setData(Qt.ItemDataRole.UserRole, str(r["path"]))
                self.table.setItem(i, c, item)
        self.table.resizeColumnsToContents()
        self.table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        self.table.setSortingEnabled(True)

    def selected(self):
        row = self.table.currentRow()
        if row < 0:
            return None
        item = self.table.item(row, 0)
        return Path(item.data(Qt.ItemDataRole.UserRole)) if item else None

    def show_summary(self):
        p = self.selected()
        if not p:
            return
        txt = p.with_suffix(".txt")
        try:
            self.summary.setPlainText(txt.read_text(encoding="utf-8-sig", errors="replace"))
        except OSError:
            self.summary.setPlainText("(no summary file)")

    def open_wireshark(self):
        p = self.selected()
        if not p:
            return
        if core.WIRESHARK.exists():
            subprocess.Popen([str(core.WIRESHARK), str(p)])
        else:
            os.startfile(str(p))

    def open_folder(self):
        p = self.selected()
        if p:
            subprocess.Popen(["explorer", "/select,", str(p)])
        else:
            os.startfile(self.source.currentData())


# ---------------- Logs tab ----------------
class LogsTab(QWidget):
    def __init__(self):
        super().__init__()
        v = QVBoxLayout(self)
        top = QHBoxLayout()
        self.which = QComboBox()
        self.which.addItem("Service log", str(core.LOG_FILE))
        self.which.addItem("Install log", str(core.INSTALL_LOG))
        self.which.currentIndexChanged.connect(self.refresh)
        top.addWidget(self.which)
        self.path_label = QLabel()
        top.addWidget(self.path_label, 1)
        self.auto = QCheckBox("Auto refresh", checked=True)
        top.addWidget(self.auto)
        b = QPushButton("Refresh")
        b.clicked.connect(self.refresh)
        top.addWidget(b)
        v.addLayout(top)
        self.text = QPlainTextEdit(readOnly=True)
        self.text.setFont(MONO)
        self.text.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        v.addWidget(self.text, 1)
        QTimer(self, interval=5000, timeout=lambda: self.auto.isChecked() and self.isVisible() and self.refresh()
               ).start()
        self.refresh()

    def refresh(self):
        path = self.which.currentData()
        self.path_label.setText(path)
        bar = self.text.verticalScrollBar()
        at_end = bar.value() >= bar.maximum() - 2
        self.text.setPlainText(tail(path))
        if at_end:
            bar.setValue(bar.maximum())


# ---------------- Settings tab ----------------
class SettingsTab(QWidget):
    saved = pyqtSignal(dict)

    def __init__(self):
        super().__init__()
        v = QVBoxLayout(self)
        form = QFormLayout()
        self.widgets = {}

        def spin(lo, hi):
            s = QSpinBox()
            s.setRange(lo, hi)
            return s

        spec = [
            ("dest_share", "Destination share", QLineEdit()),
            ("proc_pattern", "8x8 process name contains", QLineEdit()),
            ("active_pkts", "Packets per slice = in call", spin(1, 1_000_000)),
            ("end_slices", "Quiet slices before call ends", spin(1, 360)),
            ("slice_sec", "Slice length (seconds)", spin(1, 600)),
            ("ring_files", "Ring buffer files", spin(2, 100_000)),
            ("keep_days", "Keep local captures (days)", spin(1, 3650)),
            ("snaplen", "Bytes kept per packet", spin(64, 65535)),
            ("capture_filter", "Capture filter", QLineEdit()),
        ]
        for key, label, w in spec:
            form.addRow(label + ":", w)
            self.widgets[key] = w
        v.addLayout(form)

        h = QHBoxLayout()
        for text, fn in [("Save", self.save), ("Reload", self.load), ("Defaults", self.defaults)]:
            b = QPushButton(text)
            b.clicked.connect(fn)
            h.addWidget(b)
        h.addStretch()
        v.addLayout(h)
        note = QLabel(f"Saved to {core.CONFIG_FILE}. The service reads it at startup, so it's restarted on save.\n"
                      "A package that contains its own config.json overwrites this on install.")
        note.setWordWrap(True)
        v.addWidget(note)
        v.addStretch()
        self.load()

    def apply(self, cfg):
        for k, w in self.widgets.items():
            w.setText(str(cfg[k])) if isinstance(w, QLineEdit) else w.setValue(int(cfg[k]))

    def load(self):
        self.apply(core.load_config())

    def defaults(self):
        self.apply(core.DEFAULTS)

    def save(self):
        cfg = core.load_config()
        for k, w in self.widgets.items():
            cfg[k] = w.text().strip() if isinstance(w, QLineEdit) else w.value()
        try:
            core.save_config(cfg)
        except OSError as e:
            QMessageBox.warning(self, "Settings", f"Could not save: {e}")
            return
        self.saved.emit(cfg)
        if core.task_state() is not None:
            QApplication.setOverrideCursor(Qt.CursorShape.WaitCursor)
            try:
                core.stop_capture()
                core.start_task()
            finally:
                QApplication.restoreOverrideCursor()
            QMessageBox.information(self, "Settings", "Saved and capture service restarted.")
        else:
            QMessageBox.information(self, "Settings", "Saved.")


# ---------------- Main window ----------------
class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle(f"CallCapture Manager {core.VERSION}")
        self.resize(1050, 720)
        tabs = QTabWidget()
        self.status = StatusTab()
        self.calls = CallsTab()
        self.logs = LogsTab()
        self.settings = SettingsTab()
        self.settings.saved.connect(lambda cfg: self.calls.set_share(cfg["dest_share"]))
        tabs.addTab(self.status, "Status")
        tabs.addTab(self.calls, "Calls")
        tabs.addTab(self.logs, "Logs")
        tabs.addTab(self.settings, "Settings")
        tabs.currentChanged.connect(lambda i: tabs.widget(i) is self.calls and self.calls.refresh())
        self.setCentralWidget(tabs)


def main():
    app = QApplication(sys.argv)
    app.setStyle("Fusion")
    w = MainWindow()
    w.show()
    if not is_admin():
        QMessageBox.warning(w, "CallCapture Manager",
                            "Not running as administrator.\nInstall, uninstall, start/stop and settings "
                            "changes will fail. Right-click → Run as administrator.")
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
