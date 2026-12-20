"""Aegis 10 Windows desktop application.

Project credit: Michael Martinez
Project seal: YS3F-1MJM
"""
import os
from pathlib import Path
import queue
import shutil
import sys
import tempfile
import threading
import time
import tkinter as tk
from tkinter import filedialog, messagebox, simpledialog, ttk

from engine import CLAMAV_MAX_FILE_BYTES, Cancelled, Engine, certificate_args, files_under, run, stamp
import windows_security
import startup
import tray
import process_rules
import settings_password
import memory_watch

BUNDLED_ENGINE = Path(__file__).resolve().parent / "clamav"
DATA = (Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "Aegis10").resolve()
EXCLUDED = (DATA, BUNDLED_ENGINE.parent)


# Background, navigation, panel, highlight, border, text, muted, accent, accent text.
THEMES = {
    "Graphite + Mint": ("#101719", "#131d20", "#1a2629", "#213832", "#344b47",
                       "#eef6f2", "#a9bfba", "#73f1ba", "#0a2920"),
    "Obsidian + Ice Blue": ("#10171f", "#131d29", "#1b2835", "#203746", "#354b5c",
                            "#f0f7ff", "#acbecf", "#9cdefb", "#102733"),
    "Light Titanium": ("#f6f7fb", "#eceef5", "#ffffff", "#e8e9fa", "#cbd2e2",
                       "#1a2341", "#4d5a75", "#4346c5", "#ffffff"),
}
DEFAULT_THEME = "Obsidian + Ice Blue"


class App:
    def __init__(self, root):
        self.root = root
        self.events = queue.Queue()
        self.worker = None
        self.watching_now = False
        self.cancel = threading.Event()
        self.watch = None
        self.seen = {}
        self.retry = {}
        self.next_watch = 0
        self.engine = None
        self.defender_status = "Windows protection status has not been checked."
        self.next_update = 0
        self.next_automatic_scan = 0
        self.next_network_check = 0
        self.last_network_status = None
        self.automated = False
        self.auto = tk.BooleanVar(value=False)
        self.pua = tk.BooleanVar(value=False)
        self.resident = tk.BooleanVar(value=False)
        self.hide_minimized = tk.BooleanVar(value=False)
        self.remove_tray_icon = None
        self.process_rules = {}
        self.process_worker = None
        self.ram_limit = 0
        self.ram_monitor_enabled = False
        self.ram_auto_stop = False
        self.ram_worker = None
        self.ram_monitor = None
        self.next_ram_check = 0
        self.process_stop = threading.Event()
        self.next_process_check = 0
        try:
            self.process_rules = process_rules.load_rules(DATA / "process-rules.json")
        except (OSError, ValueError) as exc:
            self.report(f"Could not load process rules: {exc}")
        self.scan_pua = False
        self.guard_pua = None
        try:
            saved_theme = (DATA / "theme.txt").read_text(encoding="utf-8").strip()
        except OSError:
            saved_theme = DEFAULT_THEME
        self.theme = saved_theme if saved_theme in THEMES else DEFAULT_THEME
        self.build_menu()
        try:
            self.resident.set(startup.enabled())
        except OSError as exc:
            self.report(f"Unable to read sign-in settings: {exc}")
        self.restore_settings()
        root.protocol("WM_DELETE_WINDOW", self.close)
        root.bind("<Unmap>", self.on_minimize, add="+")
        root.after(200, self.tick)
        if "--background" not in sys.argv and not (DATA / "setup-complete").exists():
            root.after_idle(self.setup_window)

    def setup_window(self):
        window = tk.Toplevel(self.root)
        window.title("Aegis setup")
        window.transient(self.root)
        window.resizable(False, False)
        panel = ttk.Frame(window, padding=24)
        panel.pack(fill="both", expand=True)
        ttk.Label(panel, text="Welcome to Aegis", font=("Segoe UI", 20, "bold")).pack(anchor="w")
        ttk.Label(panel, text="To begin, choose how Aegis should protect this PC.",
                  wraplength=520, justify="left").pack(anchor="w", pady=(4, 16))
        automated = tk.BooleanVar(master=window, value=True)
        firewall = tk.BooleanVar(master=window, value=False)
        ttk.Checkbutton(panel, text="Set up Automated Mode", variable=automated).pack(anchor="w")
        ttk.Label(panel, text="Starts Aegis at sign-in, scans Downloads for new files, "
                  "updates signatures, and schedules a daily Quick Scan.",
                  wraplength=500, justify="left").pack(anchor="w", padx=20, pady=(0, 12))
        ttk.Checkbutton(panel, text="Enable Windows Firewall for Public networks",
                        variable=firewall).pack(anchor="w")
        ttk.Label(panel, text="Uses Windows Firewall to enforce the existing Public rules. "
                  "Windows asks for administrator approval.",
                  wraplength=500, justify="left").pack(anchor="w", padx=20, pady=(0, 12))
        ttk.Label(panel, text="To protect downloads and block sites, open Browser Guard setup "
                  "from the dashboard after this wizard.",
                  wraplength=490, justify="left").pack(anchor="w", pady=(0, 14))

        def finish(skip=False):
            if not skip and not self.authorize_settings(window):
                return
            if not skip and firewall.get() and self.worker:
                messagebox.showinfo("Aegis setup", "Wait for the current operation to finish.",
                                    parent=window)
                return
            if not skip and automated.get() and not self.automated:
                self.toggle_automated()
                if not self.automated:
                    return
            if not skip and firewall.get():
                self.begin("Enabling Public Firewall", lambda: self.report(
                    windows_security.enable_public_firewall(self.cancel.is_set)),
                    requires_engine=False)
            try:
                (DATA / "setup-complete").touch()
            except OSError as exc:
                self.report(f"Could not save setup completion: {exc}")
            window.destroy()

        actions = ttk.Frame(panel)
        actions.pack(fill="x")
        ttk.Button(actions, text="Skip for now", command=lambda: finish(skip=True)).pack(side="left")
        ttk.Button(actions, text="Finish setup", command=finish,
                   style="Primary.TButton").pack(side="right")
        window.grab_set()

    def set_theme(self, theme):
        if theme == self.theme or theme not in THEMES:
            return
        if not self.authorize_settings():
            self.theme_picker.set(self.theme)
            return
        try:
            (DATA / "theme.txt").write_text(theme, encoding="utf-8")
        except OSError as exc:
            self.report(f"Could not save theme: {exc}")
            self.theme_picker.set(self.theme)
            return
        self.theme = theme
        self.build_menu()

    def build_menu(self):
        root = self.root
        background, rail, panel, hero, border, primary, muted, accent, ink = THEMES[self.theme]
        ui_font = "Segoe UI" if os.name == "nt" else "Liberation Sans"
        mono_font = "Consolas" if os.name == "nt" else "Liberation Mono"
        status_text = "Choose the ClamAV installation folder."
        guard_text = "Off"
        activity = ""
        cancel_state = "disabled"
        active_page = "Overview"
        if hasattr(self, "shell"):
            status_text = self.status.cget("text")
            guard_text = self.guard.cget("text")
            activity = self.log.get("1.0", "end-1c")
            cancel_state = str(self.cancel_button.cget("state"))
            active_page = self.page
            self.shell.destroy()
        else:
            root.title("Aegis 10")
            root.geometry("1060x720")
            root.minsize(880, 620)
        root.configure(bg=background)

        style = ttk.Style(root)
        style.theme_use("clam")
        style.configure(".", background=background, foreground=primary, font=(ui_font, 10))
        style.configure("TButton", background=panel, foreground=primary, bordercolor=border,
                        lightcolor=panel, darkcolor=panel, focuscolor=accent, padding=(12, 9))
        style.map("TButton", background=[("pressed", hero), ("active", hero)],
                  foreground=[("disabled", muted)])
        style.configure("Primary.TButton", background=accent, foreground=ink, bordercolor=accent,
                        lightcolor=accent, darkcolor=accent, font=(ui_font, 11, "bold"))
        style.map("Primary.TButton", background=[("pressed", accent), ("active", accent)],
                  foreground=[("pressed", ink), ("active", ink)])
        style.configure("Nav.TButton", background=rail, bordercolor=rail, lightcolor=rail,
                        darkcolor=rail, anchor="w")
        style.configure("ActiveNav.TButton", background=hero, foreground=primary,
                        bordercolor=border, lightcolor=hero, darkcolor=hero,
                        anchor="w", font=(ui_font, 10, "bold"))
        style.configure("TCheckbutton", indicatorbackground=panel)
        style.map("TCheckbutton", indicatorbackground=[("selected", accent)])
        style.configure("TCombobox", fieldbackground=panel, background=panel, foreground=primary,
                        arrowcolor=primary, bordercolor=border, lightcolor=panel, darkcolor=panel)
        style.map("TCombobox", fieldbackground=[("readonly", panel)],
                  selectbackground=[("readonly", panel)], selectforeground=[("readonly", primary)])
        style.configure("Treeview", background=panel, fieldbackground=panel, foreground=primary,
                        bordercolor=border, rowheight=26)
        style.configure("Treeview.Heading", background=hero, foreground=primary, bordercolor=border)

        def label(parent, title, size=10, color=None, bold=False):
            return tk.Label(parent, text=title, bg=parent.cget("bg"), fg=color or primary,
                            font=(ui_font, size, "bold" if bold else "normal"),
                            anchor="w", justify="left")

        def card(parent, bg=panel, padding=14):
            return tk.Frame(parent, bg=bg, padx=padding, pady=padding,
                            highlightthickness=1, highlightbackground=border)

        self.shell = tk.Frame(root, bg=background)
        self.shell.pack(fill="both", expand=True)
        nav = tk.Frame(self.shell, bg=rail, width=193, padx=13, pady=20,
                       highlightthickness=1, highlightbackground=border)
        nav.pack(side="left", fill="y")
        nav.pack_propagate(False)
        label(nav, "Aegis 10", 21, bold=True).pack(fill="x", pady=(0, 24))
        content = tk.Frame(self.shell, bg=background, padx=26, pady=20)
        content.pack(side="left", fill="both", expand=True)
        pages = {name: tk.Frame(content, bg=background) for name in ("Overview", "Scans", "Settings")}
        navigation = {}

        def show_page(name):
            self.page = name
            for key, pane in pages.items():
                if key == name:
                    pane.pack(fill="both", expand=True)
                else:
                    pane.pack_forget()
                navigation[key].configure(style="ActiveNav.TButton" if key == name else "Nav.TButton")

        for name in ("Overview", "Scans", "Quarantine", "Settings"):
            action = self.quarantine_window if name == "Quarantine" else lambda page=name: show_page(page)
            button = ttk.Button(nav, text=name, command=action, style="Nav.TButton")
            button.pack(fill="x", pady=(0, 4))
            if name in pages:
                navigation[name] = button
        ttk.Button(nav, text="Exit Aegis", command=self.exit_app,
                   style="Nav.TButton").pack(side="bottom", fill="x")
        self.theme_picker = ttk.Combobox(nav, values=tuple(THEMES), state="readonly",
                                         width=19, height=3)
        self.theme_picker.set(self.theme)
        self.theme_picker.pack(side="bottom", fill="x", pady=(4, 12))
        self.theme_picker.bind("<<ComboboxSelected>>",
                               lambda event: self.set_theme(self.theme_picker.get()))
        label(nav, "Theme", color=muted).pack(side="bottom", fill="x")

        overview = pages["Overview"]
        banner = card(overview, hero, padding=16)
        banner.pack(fill="x", pady=(0, 14))
        icon = tk.Canvas(banner, width=56, height=56, bg=hero, highlightthickness=0)
        icon.pack(side="left", padx=(0, 14))
        icon.create_polygon(28, 5, 48, 13, 45, 35, 37, 44, 28, 50, 19, 44, 11, 35,
                            8, 13, fill=panel, outline=accent, width=2)
        icon.create_line(28, 6, 28, 49, fill=accent, width=2)
        copy = tk.Frame(banner, bg=hero)
        copy.pack(side="left", fill="both", expand=True)
        label(copy, "Protection status", 10, muted, True).pack(fill="x")
        self.status = label(copy, status_text, 15, bold=True)
        self.status.config(wraplength=385)
        self.status.pack(fill="x", pady=(3, 0))
        self.cancel_button = ttk.Button(banner, text="Cancel", command=self.request_cancel,
                                        state=cancel_state)
        self.cancel_button.pack(side="right")

        actions = tk.Frame(overview, bg=background)
        actions.pack(fill="x", pady=(0, 15))
        ttk.Button(actions, text="Scan now", command=self.quick_scan,
                   style="Primary.TButton").pack(side="left", padx=(0, 8))
        ttk.Button(actions, text="All-Out Scan", command=self.all_out_scan).pack(side="left")
        ttk.Button(actions, text="Update signatures", command=self.update).pack(side="right")

        tiles = tk.Frame(overview, bg=background)
        tiles.pack(fill="x", pady=(0, 16))
        for index, title in enumerate(("Folder Guard", "RAM Monitor", "Browser Guard")):
            tiles.columnconfigure(index, weight=1, uniform="protections")
            tile = card(tiles)
            tile.grid(row=0, column=index, sticky="nsew", padx=(0, 9 if index < 2 else 0))
            label(tile, title, 12, bold=True).pack(fill="x")
            if index == 0:
                self.guard = label(tile, guard_text, color=muted)
                self.guard.config(wraplength=155)
                self.guard.pack(fill="x", pady=(5, 8))
                self.watch_button = ttk.Button(tile, text="Stop watching" if self.watch else "Watch folder",
                    command=lambda: self.settings_action(self.stop_watch if self.watch else self.start_watch))
                self.watch_button.pack(fill="x", side="bottom")
            else:
                detail = ("RAM alerts and module scans" if index == 1 else "Chrome and Edge controls")
                label(tile, detail, color=muted).pack(fill="x", pady=(5, 8))
                ttk.Button(tile, text="RAM settings" if index == 1 else "Browser setup",
                           command=self.ram_settings if index == 1 else self.browser_guard_setup
                           ).pack(fill="x", side="bottom")

        log_header = tk.Frame(overview, bg=background)
        log_header.pack(fill="x", pady=(0, 6))
        label(log_header, "Activity", 14, bold=True).pack(side="left")
        ttk.Button(log_header, text="Save report", command=self.save_report).pack(side="right")
        log_frame = card(overview, padding=0)
        log_frame.pack(fill="both", expand=True)
        self.log = tk.Text(log_frame, wrap="word", bg=panel, fg=primary, relief="flat",
                           padx=12, pady=12, highlightthickness=0, borderwidth=0,
                           height=4, width=1, font=(mono_font, 10))
        self.log.insert("1.0", activity)
        self.log.configure(state="disabled")
        scrollbar = ttk.Scrollbar(log_frame, orient="vertical", command=self.log.yview)
        self.log.configure(yscrollcommand=scrollbar.set)
        scrollbar.pack(side="right", fill="y")
        self.log.pack(fill="both", expand=True)
        self.log.see("end")
        self.empty_log = label(log_frame, "No activity in this session.", color=muted)
        if not activity:
            self.empty_log.place(x=12, y=10)

        scans = pages["Scans"]
        label(scans, "Scans", 22, bold=True).pack(fill="x", pady=(0, 14))
        for title, detail, action in (
            ("Scan file", "Check a single file for threats.", lambda: self.choose_scan(False)),
            ("Scan folder", "Check a folder and its subfolders.", lambda: self.choose_scan(True)),
            ("Screen file copy", "Save a copy only after an OK verdict.", self.intake),
            ("Scan saved email", "Check exported email and attachments.", self.scan_email),
            ("Export rescue scanner", "Copy the scanner and definitions for offline rescue.", self.export_rescue),
        ):
            row = card(scans, padding=12)
            row.pack(fill="x", pady=(0, 8))
            ttk.Button(row, text=title, command=action).pack(side="right")
            label(row, detail, color=muted).pack(side="left")

        settings = pages["Settings"]
        label(settings, "Settings", 22, bold=True).pack(fill="x", pady=(0, 14))
        toggles = card(settings)
        toggles.pack(fill="x", pady=(0, 12))
        label(toggles, "Background and updates", 12, bold=True).pack(fill="x", pady=(0, 8))
        style.configure("Card.TCheckbutton", background=panel, foreground=primary)
        style.map("Card.TCheckbutton", background=[("active", panel)],
                  indicatorbackground=[("selected", accent)])
        for title, variable, command in (
            ("Run in background at sign-in", self.resident, self.toggle_resident),
            ("Hide minimized window in notification area", self.hide_minimized, self.save_settings),
            ("Auto-update every 6 hours", self.auto, self.save_settings),
            ("Detect unwanted apps", self.pua, self.save_settings),
        ):
            ttk.Checkbutton(toggles, text=title, variable=variable, style="Card.TCheckbutton",
                            command=lambda flag=variable, change=command: self.settings_toggle(flag, change)
                            ).pack(anchor="w", pady=3)
        self.automated_button = ttk.Button(toggles,
            text="Disable Automated Mode" if self.automated else "Enable Automated Mode",
            command=lambda: self.settings_action(self.toggle_automated), style="Primary.TButton")
        self.automated_button.pack(anchor="w", pady=(8, 0))

        settings_tools = tk.Frame(settings, bg=background)
        settings_tools.pack(fill="x")
        for index, (title, action) in enumerate((
            ("Process rules", self.process_window), ("RAM settings", self.ram_settings),
            ("Windows protection", self.protection_window), ("Setup", self.setup_window),
            ("Settings password", self.change_settings_password),
            ("Set engine folder", lambda: self.settings_action(self.choose_engine)),
        )):
            settings_tools.columnconfigure(index % 2, weight=1)
            ttk.Button(settings_tools, text=title, command=action).grid(
                row=index // 2, column=index % 2, sticky="ew", padx=(0, 8), pady=(0, 8))
        show_page(active_page)

    def restore_settings(self):
        settings = DATA / "settings.txt"
        try:
            directory, auto, *options = settings.read_text(encoding="utf-8").splitlines()
            self.pua.set("detect-pua" in options)
            self.hide_minimized.set("hide-minimized" in options)
            self.ram_monitor_enabled = "ram-monitor" in options
            self.ram_auto_stop = "ram-stop" in options
            limit = next((item[10:] for item in options if item.startswith("ram-limit=")), "0")
            self.ram_limit = int(limit) if limit.isdecimal() and len(limit) <= 3 and int(limit) <= 100 else 0
            self.auto.set(auto == "yes")
            self.set_engine(Path(directory))
            self.set_automated("automated" in options)
            if self.resident.get():
                for option in options:
                    if option.startswith("watch="):
                        self.queue_watch(Path(option.removeprefix("watch=")))
                        break
        except (OSError, ValueError):
            if BUNDLED_ENGINE.is_dir():
                try:
                    self.set_engine(BUNDLED_ENGINE)
                    return
                except OSError as exc:
                    self.report(str(exc))
            for variable in ("ProgramW6432", "ProgramFiles", "ProgramFiles(x86)"):
                base = os.environ.get(variable)
                if base and (Path(base) / "ClamAV" / "clamscan.exe").is_file():
                    try:
                        self.set_engine(Path(base) / "ClamAV")
                        break
                    except OSError:
                        continue

    def save_settings(self):
        if self.engine:
            try:
                mode = "yes" if self.auto.get() else "no"
                (DATA / "settings.txt").write_text(
                    f"{self.engine.scanner.parent}\n{mode}\n"
                    + ("detect-pua\n" if self.pua.get() else "")
                    + ("automated\n" if self.automated else "")
                    + ("hide-minimized\n" if self.hide_minimized.get() else "")
                    + ("ram-monitor\n" if self.ram_monitor_enabled else "")
                    + ("ram-stop\n" if self.ram_auto_stop else "")
                    + f"ram-limit={self.ram_limit}\n"
                    + (f"watch={self.watch}\n" if self.watch else ""), encoding="utf-8")
                self.next_update = time.monotonic()
            except OSError as exc:
                self.report(str(exc))

    def authorize_settings(self, parent=None):
        path = DATA / "settings-password.txt"
        if not path.exists():
            return True
        parent = parent or self.root
        password = simpledialog.askstring("Settings locked", "Enter the Aegis settings password.",
                                          show="*", parent=parent)
        if password is None:
            return False
        try:
            if settings_password.verify(path, password):
                return True
        except (OSError, ValueError) as exc:
            messagebox.showerror("Settings password", str(exc), parent=parent)
            return False
        messagebox.showerror("Settings password", "Incorrect password.", parent=parent)
        return False

    def settings_action(self, action):
        if self.authorize_settings():
            action()

    def settings_toggle(self, variable, action):
        if self.authorize_settings():
            action()
        else:
            variable.set(not variable.get())

    def change_settings_password(self):
        if not self.authorize_settings():
            return
        path = DATA / "settings-password.txt"
        password = simpledialog.askstring(
            "Settings password", "Enter a new PIN or password (at least 4 characters). "
            "Leave blank to remove the password.",
            show="*", parent=self.root)
        if password is None:
            return
        try:
            if not password:
                if path.exists() and messagebox.askyesno(
                        "Settings password", "Remove the settings password?", parent=self.root):
                    path.unlink()
                    self.report("Settings password removed.")
                return
            if len(password) < 4:
                messagebox.showerror("Settings password", "Use at least 4 characters.", parent=self.root)
                return
            repeat = simpledialog.askstring("Settings password", "Re-enter the new password.",
                                            show="*", parent=self.root)
            if repeat != password:
                if repeat is not None:
                    messagebox.showerror("Settings password", "Passwords do not match.", parent=self.root)
                return
            settings_password.set_password(path, password)
            self.report("Settings password saved.")
        except OSError as exc:
            messagebox.showerror("Settings password", str(exc), parent=self.root)

    def set_automated(self, enabled):
        self.automated = enabled
        self.automated_button.config(
            text="Disable Automated Mode" if enabled else "Enable Automated Mode")

    def toggle_automated(self):
        if not self.engine:
            self.report("Set the scan engine before enabling Automated Mode.")
            return
        if self.automated:
            self.set_automated(False)
            self.save_settings()
            self.report("Automated scans and signature updates are off. Review the separate "
                        "Folder Guard and background settings to stop those features.")
            return
        if not self.resident.get():
            self.resident.set(True)
            self.toggle_resident()
            if not self.resident.get():
                return
        if not self.watch:
            downloads = (Path.home() / "Downloads").resolve()
            if downloads.is_dir():
                self.queue_watch(downloads)
            else:
                self.report("Downloads folder unavailable. Choose Watch folder to set a location.")
        self.next_automatic_scan = 0
        self.set_automated(True)
        self.save_settings()
        self.report("Automated Mode on. Aegis checks for signature updates every six hours "
                    "and runs a report-only Quick Scan at launch and every 24 hours.")

    def toggle_resident(self):
        on = self.resident.get()
        try:
            startup.set_enabled(on)
        except OSError as exc:
            self.resident.set(not on)
            messagebox.showerror("Background mode", str(exc))
            return
        if on:
            self.report("Background mode on. Closing minimizes Aegis to the taskbar. "
                        "Use Exit Aegis to stop it.")
        else:
            self.report("Background mode off. Closing exits Aegis.")

    def set_engine(self, directory):
        engine = Engine(directory, DATA)
        if not engine.scanner.is_file() or not engine.updater.is_file():
            raise OSError("Choose a folder containing clamscan.exe and freshclam.exe.")
        self.engine = engine
        self.status.config(text="ClamAV ready")
        if not self.engine.has_signatures():
            self.status.config(text="First scan downloads signatures automatically.")

    def choose_engine(self):
        if self.worker:
            return
        folder = filedialog.askdirectory()
        if folder:
            try:
                self.set_engine(Path(folder))
                self.save_settings()
            except OSError as exc:
                messagebox.showerror("ClamAV setup", str(exc))

    def report(self, message):
        self.events.put(("log", message))

    def begin(self, label, callback, quiet=False, requires_engine=True, *, prepare_scan=False):
        if self.worker:
            if not quiet:
                self.report("Another operation is running. Use Cancel to stop it.")
            return
        if requires_engine and not self.engine:
            messagebox.showinfo("ClamAV setup", "Install ClamAV and choose its engine folder.")
            return
        self.status.config(text=label)
        self.cancel.clear()
        self.watching_now = quiet
        self.scan_pua = self.pua.get()
        self.cancel_button.config(state="normal")

        def work():
            try:
                if prepare_scan and not self.engine.has_signatures():
                    self.events.put(("status", "Downloading signatures for the first scan…"))
                    self.report("Downloading ClamAV signatures. The first scan requires internet access.")
                    self.report(self.engine.update(self.cancel.is_set))
                    if not self.engine.has_signatures():
                        raise RuntimeError("The download did not supply scan signatures.")
                    self.events.put(("status", label))
                if self.cancel.is_set():
                    raise Cancelled
                callback()
                self.events.put(("done", "Cancelled" if self.cancel.is_set() else "Ready"))
            except Cancelled:
                self.report(f"{label} cancelled.")
                self.events.put(("done", "Cancelled"))
            except Exception as exc:
                self.report(f"{label} failed: {exc}")
                self.events.put(("done", "Operation failed. See report."))

        self.worker = threading.Thread(target=work)
        self.worker.start()

    def update(self):
        self.next_update = time.monotonic() + 21600
        self.begin("Updating signatures", lambda: self.report(self.engine.update(self.cancel.is_set)))

    def target(self, path):
        if any(path.resolve().is_relative_to(excluded) for excluded in EXCLUDED):
            messagebox.showerror("Scan scope",
                                 "Aegis skips its own program and data folders.")
            return False
        return True

    def choose_scan(self, directory):
        choice = filedialog.askdirectory() if directory else filedialog.askopenfilename()
        if not choice:
            return
        path = Path(choice).absolute()
        if not self.target(path):
            return
        auto_quarantine = messagebox.askyesno(
            "Scan action", "Move flagged files into quarantine? Choose No for a report-only scan.")
        self.begin("Scanning", lambda: self.scan_path(path, auto_quarantine), prepare_scan=True)

    def quick_scan(self):
        roots = [Path.home() / name for name in ("Downloads", "Desktop")]
        for variable in ("APPDATA", "PROGRAMDATA"):
            base = os.environ.get(variable)
            if base:
                roots.append(Path(base) / "Microsoft" / "Windows" / "Start Menu" /
                             "Programs" / "Startup")
        roots = [path for path in roots if path.is_dir()]
        if not roots:
            self.report("No Quick Scan folders were found. Use Scan folder to choose a location.")
            return
        self.begin("Quick scan", lambda: self.scan_paths(roots), prepare_scan=True)

    def all_out_scan(self):
        drive = Path(os.environ.get("SystemRoot", r"C:\Windows")).anchor
        if not drive or not Path(drive).is_dir():
            self.report("Windows drive unavailable. Use Scan folder to select a location.")
            return
        self.begin("All-Out Scan", lambda: self.scan_paths([Path(drive)], deep=True),
                   prepare_scan=True)

    def scan_email(self):
        sources = filedialog.askopenfilenames(
            title="Choose saved email files",
            filetypes=[("Saved email", "*.eml *.mbox"), ("All files", "*.*")])
        paths = [Path(path).absolute() for path in sources]
        if paths and all(self.target(path) for path in paths):
            self.begin("Scanning saved email", lambda: self.scan_paths(paths), prepare_scan=True)

    def browser_guard_setup(self):
        folder = Path(__file__).resolve().parent / "browser-guard"
        messagebox.showinfo(
            "Browser Guard setup",
            "In Chrome or Edge, open the Extensions page. Enable Developer mode, "
            "choose Load unpacked, and select this folder:\n\n"
            f"{folder}\n\n"
            "Open Browser Guard from the browser toolbar. Enable phishing blocking or turn on Pause new downloads for review.")

    def export_rescue(self):
        if not self.engine or not self.engine.has_signatures():
            self.report("Select Update signatures before exporting the rescue scanner.")
            return
        choice = filedialog.askdirectory(title="Choose a writable folder for Aegis Rescue")
        if not choice:
            return
        parent = Path(choice)
        source = Path(__file__).resolve().parent / "rescue"

        def export():
            destination = parent / time.strftime("Aegis-Rescue-%Y%m%d-%H%M%S")
            with tempfile.TemporaryDirectory(dir=parent, prefix=".aegis-export-") as staging:
                kit = Path(staging) / "rescue"
                shutil.copytree(source, kit)
                signatures = kit / "signatures"
                signatures.mkdir()
                definitions = sorted(self.engine.database.glob("*.c[vl]d"))
                if not definitions:
                    raise OSError("No definitions are available to export.")
                for database in definitions:
                    if self.cancel.is_set():
                        raise Cancelled
                    shutil.copy2(database, signatures / database.name)
                if self.cancel.is_set():
                    raise Cancelled
                kit.rename(destination)
            self.report(f"Exported {destination}. See RESCUE-README.txt for boot and scan steps.")

        self.begin("Exporting Aegis Rescue", export)

    def protection_window(self):
        window = tk.Toplevel(self.root)
        window.title("Windows protection")
        window.transient(self.root)
        window.configure(bg="#141d2a")
        panel = tk.Frame(window, bg="#141d2a", padx=20, pady=18)
        panel.pack(fill="both", expand=True)
        status = tk.Label(panel, text=self.defender_status, bg="#141d2a", fg="#edf4fa",
                          anchor="w", justify="left", wraplength=460)
        status.pack(fill="x", pady=(0, 14))
        def query():
            info = windows_security.get_status(self.cancel.is_set)
            labels = (("AntivirusEnabled", "Defender antivirus"),
                      ("RealTimeProtectionEnabled", "Real-time monitoring"),
                      ("BehaviorMonitorEnabled", "Behavior monitoring"),
                      ("IsTamperProtected", "Defender tamper protection"))
            lines = [f"Defender mode: {info.get('AMRunningMode') or 'Unavailable'}"]
            for key, title in labels:
                value = info.get(key)
                state = "On" if value is True else "Off" if value is False else "Unavailable"
                lines.append(f"{title}: {state}")
            self.events.put(("defender", "\n".join(lines)))

        def request_status():
            self.begin("Checking Windows protection", query, requires_engine=False)

        def open_security():
            try:
                windows_security.open_security()
            except OSError as exc:
                messagebox.showerror("Windows Security", str(exc), parent=window)

        actions = tk.Frame(panel, bg="#141d2a")
        actions.pack(fill="x")
        ttk.Button(actions, text="Refresh status", command=request_status).pack(side="left")
        ttk.Button(actions, text="Open Windows Security", command=open_security).pack(
            side="left", padx=(8, 0))

        def check_network():
            def query_network():
                result = windows_security.get_network_status(self.cancel.is_set)
                self.report(result)
                self.events.put(("defender", result))
            self.begin("Checking network settings", query_network, requires_engine=False)

        ttk.Button(actions, text="Check network settings", command=check_network).pack(
            side="left", padx=(8, 0))

        def refresh_view():
            status.configure(text=self.defender_status)
            window.after(300, refresh_view)

        refresh_view()

    def scan_path(self, path, auto_quarantine):
        self.scan_paths([path], auto_quarantine)

    def scan_paths(self, roots, auto_quarantine=False, *, deep=False):
        self.report("Scanning: " + ", ".join(map(str, roots)))
        stop = self.cancel.is_set
        paths = (file for root in roots for file in files_under(root, self.report, EXCLUDED, stop))
        counts = self.engine.scan(paths, self.report, self.isolate if auto_quarantine else None,
                                  stop, lambda count: self.events.put(("progress", count)),
                                  detect_pua=self.scan_pua or deep)
        self.summary(counts)

    def summary(self, counts):
        scanned, flagged, incomplete = counts
        self.report(f"Scan finished. {scanned} verdicts, {flagged} flagged, "
                    f"{incomplete} incomplete or failed actions. See individual warnings.")

    def isolate(self, path, original, sample, verdict):
        if self.engine.quarantine(path, original, sample, verdict):
            self.report(f"Quarantined {path}")
        elif verdict.endswith(" FOUND"):
            self.report(f"Left in place for review: {path}")

    def intake(self):
        source = filedialog.askopenfilename(title="Choose a file to screen")
        if not source:
            return
        source = Path(source).absolute()
        if not self.target(source):
            return
        destination = filedialog.asksaveasfilename(
            title="Save a screened copy", initialfile=f"screened-{source.name}")
        if not destination:
            return
        destination = Path(destination).absolute()
        if not self.target(destination):
            return

        def release(path, original, sample, verdict):
            if verdict != "OK":
                self.report("Blocked release. ClamAV flagged the source.")
                return
            stamp(destination.parent)
            with tempfile.TemporaryDirectory(dir=destination.parent) as staging:
                staged = Path(staging) / "screened.bin"
                shutil.copyfile(sample, staged)
                with open(str(staged) + ":Zone.Identifier", "w", encoding="ascii") as zone:
                    zone.write("[ZoneTransfer]\nZoneId=3\n")
                # Same-volume rename publishes the copy atomically and preserves the zone mark.
                staged.rename(destination)
            self.report(f"Released screened copy: {destination}")

        def screen():
            if destination.exists():
                raise OSError("Choose a new output filename. Existing files are preserved.")
            self.summary(self.engine.scan([source], self.report, release, self.cancel.is_set,
                                               detect_pua=self.scan_pua))

        self.begin("Screening before release", screen, prepare_scan=True)

    def start_watch(self):
        if not self.engine:
            messagebox.showinfo("ClamAV setup", "Configure ClamAV before starting the guard.")
            return
        folder = filedialog.askdirectory(title="Choose a folder to watch", mustexist=True)
        if not folder or not self.target(Path(folder)):
            return
        try:
            path = Path(folder).resolve(strict=True)
        except OSError as exc:
            self.report(f"Could not open the watched folder: {exc}")
            return
        self.queue_watch(path)
        self.save_settings()

    def queue_watch(self, path):
        self.watch = path
        self.seen.clear()
        self.retry.clear()
        self.next_watch = 0
        self.guard.config(text=f"Queued · {self.watch}")
        self.watch_button.config(text="Stop watching", command=lambda: self.settings_action(self.stop_watch))

    def stop_watch(self):
        if self.watching_now:
            self.request_cancel()
        self.watch = None
        self.save_settings()
        self.guard.config(text="Off")
        self.watch_button.config(text="Watch folder", command=lambda: self.settings_action(self.start_watch))

    def watch_pass(self, root):
        stamp(root)
        if not root.is_dir():
            raise OSError(f"Watched directory is unavailable: {root}")
        if self.guard_pua != self.scan_pua:
            self.seen.clear()
            self.retry.clear()
            self.guard_pua = self.scan_pua
        present = set()

        def changes():
            for path in files_under(root, self.report, EXCLUDED, self.cancel.is_set):
                present.add(path)
                try:
                    current = stamp(path)
                except OSError:
                    continue
                if self.seen.get(path) == current:
                    continue
                attempted = self.retry.get(path)
                now = time.monotonic()
                if attempted and attempted[0] == current and now - attempted[1] < 10:
                    continue
                retry_time = float("inf") if current[2] > CLAMAV_MAX_FILE_BYTES else now
                self.retry[path] = (current, retry_time)
                yield path

        def guard_action(path, original, sample, verdict):
            self.isolate(path, original, sample, verdict)
            self.seen[path] = original
            self.retry.pop(path, None)

        count, flagged, incomplete = self.engine.scan(
            changes(), self.report, guard_action, self.cancel.is_set, detect_pua=self.scan_pua)
        if count or incomplete:
            self.summary((count, flagged, incomplete))
        over_limit = sum(path in present and next_retry == float("inf")
                         for path, (_, next_retry) in self.retry.items())
        if over_limit:
            self.events.put(("guard", f"{over_limit} file(s) over ClamAV size limit · {root}"))
        elif incomplete:
            self.events.put(("guard", f"Some files need a retry · {root}"))
        else:
            self.events.put(("guard", f"Watching · {len(self.seen):,} checked\n{root}"))
        if not self.cancel.is_set():
            for cache in (self.seen, self.retry):
                for path in cache.keys() - present:
                    del cache[path]

    def quarantine_window(self):
        if not self.engine or self.worker:
            return
        records = list(self.engine.records())
        if not records:
            messagebox.showinfo("Quarantine", "The quarantine is empty.")
            return
        window = tk.Toplevel(self.root)
        window.title("Quarantine")
        window.transient(self.root)
        window.grab_set()
        items = tk.Listbox(window, width=100, height=12)
        items.pack(fill="both", expand=True, padx=12, pady=12)
        for _, record in records:
            items.insert("end", f"{record['verdict']}  |  {record['path']}")

        def restore():
            if not items.curselection():
                return
            if self.worker:
                messagebox.showinfo("Restore", "Wait for the current scan or update.")
                return
            index = items.curselection()[0]
            item, record = records[index]
            destination = Path(record["path"])
            if not messagebox.askyesno("Restore flagged file",
                                        f"Restore this flagged file?\n\n{destination}", parent=window):
                return
            try:
                self.engine.restore(item, destination)
                self.report(f"Restored {destination}")
                window.destroy()
            except OSError as exc:
                messagebox.showerror("Restore failed", str(exc), parent=window)

        ttk.Button(window, text="Restore selected file", command=restore).pack(pady=(0, 12))

    def save_report(self):
        destination = filedialog.asksaveasfilename(defaultextension=".txt",
                                                   initialfile="Aegis10-report.txt")
        if destination:
            try:
                Path(destination).write_text(self.log.get("1.0", "end-1c"), encoding="utf-8")
            except OSError as exc:
                messagebox.showerror("Export report", str(exc))

    def tick(self):
        for _ in range(200):
            try:
                kind, message = self.events.get_nowait()
            except queue.Empty:
                break
            if kind == "done":
                self.worker = None
                guard_failed = self.watching_now and message.startswith("Operation failed")
                self.watching_now = False
                if guard_failed and self.watch:
                    self.guard.config(text=f"Retrying in 30 seconds · {self.watch}")
                self.cancel_button.config(state="disabled")
                self.status.config(text=message)
                self.next_watch = time.monotonic() + (30 if guard_failed else 3)
            elif kind == "guard":
                if self.watch:
                    self.guard.config(text=message)
            elif kind == "status":
                if not self.cancel.is_set():
                    self.status.config(text=message)
            elif kind == "ram-alert":
                self.report(message)
                self.show_ram_alert(message)
            elif kind == "defender":
                self.defender_status = message
            elif kind == "progress":
                if not self.cancel.is_set():
                    self.status.config(text=f"Scanning · {message:,} files checked")
            else:
                self.empty_log.place_forget()
                self.log.config(state="normal")
                self.log.insert("end", f"{time.strftime('%H:%M:%S')}  {message}\n")
                self.log.see("end")
                self.log.config(state="disabled")
        now = time.monotonic()
        self.poll_process_rules(now)
        self.poll_ram(now)
        if self.engine and not self.worker:
            if (self.auto.get() or self.automated) and now >= self.next_update:
                self.update()
            elif self.automated and now >= self.next_automatic_scan:
                self.next_automatic_scan = now + 86400
                self.quick_scan()
            elif self.automated and now >= self.next_network_check:
                self.check_network_in_background()
            elif self.watch and now >= self.next_watch:
                root = self.watch
                if not self.engine.has_signatures():
                    self.guard.config(text=f"Downloading signatures · {root}")
                self.begin("Checking watched folder", lambda: self.watch_pass(root),
                           quiet=True, prepare_scan=True)
        self.root.after(200, self.tick)

    def check_network_in_background(self):
        self.next_network_check = time.monotonic() + 600

        def inspect():
            status = windows_security.get_network_status(self.cancel.is_set)
            if status != self.last_network_status:
                heading = "Network settings changed" if self.last_network_status else "Network settings"
                self.report(f"{heading}\n{status}")
                self.last_network_status = status

        self.begin("Checking network settings", inspect, requires_engine=False)

    def request_cancel(self):
        self.cancel.set()
        self.cancel_button.config(state="disabled")
        self.status.config(text="Cancelling…")

    def ram_settings(self):
        window = tk.Toplevel(self.root)
        window.title("RAM settings")
        window.transient(self.root)
        panel = ttk.Frame(window, padding=18)
        panel.pack(fill="both", expand=True)
        enabled = tk.BooleanVar(master=window, value=self.ram_monitor_enabled)
        stop = tk.BooleanVar(master=window, value=self.ram_auto_stop)
        limit = tk.IntVar(master=window, value=self.ram_limit)
        ttk.Checkbutton(panel, text="Watch for sudden RAM growth", variable=enabled).pack(anchor="w")
        value = ttk.Label(panel, text="")
        value.pack(anchor="w", pady=(8, 0))

        def update_label(*unused):
            value.config(text=f"Process RAM limit · {limit.get()} GiB" if limit.get()
                         else "Process RAM limit · Automatic (75% of installed RAM)")

        tk.Scale(panel, from_=0, to=100, variable=limit, orient="horizontal",
                 bg="#141d2a", fg="#edf4fa", highlightthickness=0,
                 length=400, command=update_label).pack(fill="x")
        update_label()
        ttk.Checkbutton(panel, text="Automatically stop a matching process under low RAM",
                        variable=stop).pack(anchor="w", pady=(8, 0))
        ttk.Label(panel, text="Stop protection excludes Windows system files, Aegis and "
                  "programs marked Allow. Stopping a process can lose unsaved work.",
                  wraplength=470, justify="left").pack(anchor="w", pady=(5, 12))

        def save():
            if not self.authorize_settings(window):
                return
            self.ram_monitor_enabled = enabled.get()
            self.ram_auto_stop = stop.get()
            self.ram_limit = limit.get()
            self.save_settings()
            window.destroy()

        actions = ttk.Frame(panel)
        actions.pack(fill="x")
        ttk.Button(actions, text="Scan RAM", command=self.scan_ram).pack(side="left")
        ttk.Button(actions, text="Save settings", command=save,
                   style="Primary.TButton").pack(side="right")

    def scan_ram(self):
        if os.name != "nt":
            return
        import ctypes
        if not ctypes.windll.shell32.IsUserAnAdmin():
            messagebox.showinfo("Scan RAM", "Reopen Aegis as administrator to scan loaded modules.")
            return

        def scan():
            monitor = memory_watch.MemoryMonitor()
            for pid, path, size in monitor.executable_regions(self.cancel.is_set):
                self.report(f"RAM review: PID {pid} has {size:,} bytes of private writable "
                            f"executable memory · {path}")
            with tempfile.TemporaryDirectory(dir=DATA) as temp:
                result = run(self.engine.scanner, [
                    "--memory", "--infected", f"--database={self.engine.database}",
                    f"--tempdir={temp}", *certificate_args(self.engine.scanner)
                ], 900, self.cancel.is_set,
                   env={**os.environ, "TMP": temp, "TEMP": temp, "TMPDIR": temp})
            self.report(result.stdout.strip())
            if result.returncode == 1:
                self.events.put(("ram-alert", "ClamAV flagged a loaded module. Review Activity."))
            elif result.returncode != 0:
                raise RuntimeError(f"ClamAV RAM scan failed (exit {result.returncode}).")

        self.begin("Scanning RAM", scan, prepare_scan=True)

    def poll_ram(self, now):
        if os.name != "nt" or not self.ram_monitor_enabled:
            return
        if now < self.next_ram_check or (self.ram_worker and self.ram_worker.is_alive()):
            return
        self.next_ram_check = now + 5
        allowed = {path for path, action in self.process_rules.items() if action == "allow"}
        limit = self.ram_limit
        auto_stop = self.ram_auto_stop

        def stop():
            return self.process_stop.is_set() or not self.ram_monitor_enabled

        def inspect():
            try:
                if self.ram_monitor is None:
                    self.ram_monitor = memory_watch.MemoryMonitor()
                self.ram_monitor.poll(limit, auto_stop, allowed, stop,
                                      lambda message: self.events.put(("ram-alert", message)))
            except OSError as exc:
                self.report(f"RAM monitoring unavailable: {exc}")

        self.ram_worker = threading.Thread(target=inspect)
        self.ram_worker.start()

    def show_ram_alert(self, message):
        self.status.config(text="RAM alert · See Activity")
        if os.name != "nt":
            return
        try:
            if self.remove_tray_icon is None:
                self.remove_tray_icon = tray.show_icon(self.root, self.open_dashboard)
            if self.remove_tray_icon.warn("Aegis RAM alert", message):
                return
        except OSError:
            pass
        self.root.bell()

    def process_window(self):
        try:
            processes = process_rules.Processes()
        except OSError as exc:
            messagebox.showerror("Process rules", str(exc))
            return
        win = tk.Toplevel(self.root)
        win.title("Process rules")
        win.geometry("850x455")
        panel = ttk.Frame(win, padding=12)
        panel.pack(fill="both", expand=True)
        ttk.Label(panel, text="Stop rules terminate matching programs while Aegis is open. "
                  "Allow rules only affect this list.").pack(anchor="w")
        tree = ttk.Treeview(panel, columns=("rule", "pids", "path"), show="headings")
        for name, width in (("rule", 75), ("pids", 85), ("path", 630)):
            tree.heading(name, text=name.upper())
            tree.column(name, width=width, stretch=name == "path")
        tree.pack(fill="both", expand=True, pady=8)

        def refresh():
            running = {}
            try:
                for pid, path in processes.list():
                    running.setdefault(path, []).append(pid)
            except OSError as exc:
                self.report(f"Process list unavailable: {exc}")
            tree.delete(*tree.get_children())
            for path in sorted(running.keys() | self.process_rules.keys()):
                pids = ", ".join(map(str, running.get(path, ())))
                tree.insert("", "end", values=(self.process_rules.get(path, ""), pids, path))

        def apply(path, action):
            if not self.authorize_settings(win):
                return
            path = process_rules.key(path)
            if action == "stop" and not processes.may_stop(path):
                messagebox.showerror("Process rules", "Windows system files and Aegis are protected.",
                                     parent=win)
                return
            if action == "stop" and not messagebox.askyesno(
                    "Stop matching processes", "Automatically stop programs at this exact path?\n\n"
                    f"{path}\n\nUnsaved work in the program could be lost.", parent=win):
                return
            rules = self.process_rules.copy()
            if action:
                rules[path] = action
            else:
                rules.pop(path, None)
            try:
                process_rules.save_rules(DATA / "process-rules.json", rules)
            except OSError as exc:
                messagebox.showerror("Process rules", str(exc), parent=win)
                return
            self.process_rules = rules
            self.next_process_check = 0
            refresh()

        def selected(action):
            for row in tree.selection():
                apply(tree.set(row, "path"), action)

        def stop_once():
            selected_rows = tree.selection()
            if not selected_rows or not self.authorize_settings(win):
                return
            row = selected_rows[0]
            path = tree.set(row, "path")
            if not processes.may_stop(path):
                messagebox.showerror("Process rules", "Windows system files and Aegis are protected.",
                                     parent=win)
                return
            pids = [int(pid) for pid in tree.set(row, "pids").split(", ") if pid]
            if not pids:
                return
            if not messagebox.askyesno("Stop once",
                    f"Stop the selected running instances?\n\n{path}\n\nUnsaved work could be lost.",
                    parent=win):
                return
            for pid in pids:
                message = processes.stop_one(pid, path)
                if message:
                    self.report(message)
            refresh()

        def select_file(action):
            file = filedialog.askopenfilename(parent=win, filetypes=[("Programs", "*.exe")])
            if file:
                apply(Path(file), action)

        actions = ttk.Frame(panel)
        actions.pack(fill="x")
        for label, callback in (
            ("Refresh", refresh), ("Allow selected", lambda: selected("allow")),
            ("Always stop selected", lambda: selected("stop")), ("Stop once", stop_once),
            ("Clear rule", lambda: selected(None)),
            ("Allow EXE…", lambda: select_file("allow")), ("Stop EXE…", lambda: select_file("stop")),
        ):
            ttk.Button(actions, text=label, command=callback).pack(side="left", padx=(0, 5))
        refresh()

    def poll_process_rules(self, now):
        if os.name != "nt" or now < self.next_process_check:
            return
        if self.process_worker and self.process_worker.is_alive():
            return
        self.next_process_check = now + 5
        blocked = {path for path, rule in self.process_rules.items() if rule == "stop"}
        if not blocked:
            return

        def enforce():
            try:
                for message in process_rules.Processes().stop_matches(
                        blocked, self.process_stop.is_set):
                    self.report(message)
            except OSError as exc:
                self.report(f"Process rules unavailable: {exc}")

        self.process_worker = threading.Thread(target=enforce)
        self.process_worker.start()

    def on_minimize(self, event):
        if event.widget is self.root and self.root.state() == "iconic":
            self.root.after_idle(self.hide_to_tray)

    def hide_to_tray(self):
        if (os.name != "nt" or not self.hide_minimized.get()
                or self.remove_tray_icon or self.root.state() != "iconic"):
            return
        try:
            self.remove_tray_icon = tray.show_icon(self.root, self.open_dashboard)
        except OSError as exc:
            self.report(f"Notification area unavailable. Aegis remains on the taskbar. {exc}")
            return
        self.root.withdraw()

    def open_dashboard(self):
        if self.remove_tray_icon:
            self.remove_tray_icon()
            self.remove_tray_icon = None
        self.root.deiconify()
        self.root.lift()

    def close(self):
        if self.resident.get():
            self.root.iconify()
        else:
            self.exit_app()

    def exit_app(self):
        self.process_stop.set()
        if self.remove_tray_icon:
            self.remove_tray_icon()
            self.remove_tray_icon = None
        self.cancel.set()
        self.root.destroy()


if __name__ == "__main__":
    if os.name != "nt":
        raise SystemExit("Aegis 10 desktop requires Windows.")
    import msvcrt

    root = tk.Tk()
    DATA.mkdir(parents=True, exist_ok=True)
    with (DATA / "instance.lock").open("a+b") as lock:
        lock.seek(0)
        try:
            msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
        except OSError:
            root.withdraw()
            if "--background" not in sys.argv:
                messagebox.showinfo("Aegis 10", "Aegis is already open. Select it on the taskbar.")
        else:
            app = App(root)
            if "--background" in sys.argv and app.resident.get():
                root.after_idle(root.iconify)
            root.mainloop()
            if app.worker:
                app.worker.join()
            app.process_stop.set()
            if app.process_worker:
                app.process_worker.join()
            if app.ram_worker:
                app.ram_worker.join()
