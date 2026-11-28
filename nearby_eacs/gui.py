"""Dark-themed cross-platform Tkinter GUI for Nearby Recovery EACS."""

from __future__ import annotations

import asyncio
import contextlib
import importlib.util
import json
import platform
import queue
import sys
import threading
import tkinter as tk
from datetime import datetime
from tkinter import messagebox, ttk
from typing import Any, Callable, Coroutine

from . import __version__
from .ble_adv import run_parser_selftest
from .cli import (
    HARD_DEADLINE_SECONDS,
    _build_l2cap_transport,
    _check_transport_prereqs,
    _validate_ble_address,
    run_auth_probe_flow,
    run_basicconfig_read_flow,
    run_eacs_flow,
)
from .guards import run_guard_selftest
from .pair_setup import validate_six_digit_pin
from .sk_connection import DEFAULT_BLE_PSM, SKEnvelopeKeys
from .transports.bluez_l2cap import is_bluez_l2cap_supported
from .transports.bumble_l2cap import is_bumble_available, is_usbdk_installed, scan_bumble
from .transports.winrt_bleak import scan_bleak

# Dark slate theme palette
BG_ROOT = "#0f172a"
BG_CARD = "#1e293b"
BG_INPUT = "#334155"
BG_LOG = "#0b1120"
BORDER_COLOR = "#475569"
FG_TEXT = "#f8fafc"
FG_MUTED = "#94a3b8"
ACCENT_BLUE = "#38bdf8"
ACCENT_BLUE_HOVER = "#0ea5e9"
SUCCESS_GREEN = "#22c55e"
WARNING_AMBER = "#f59e0b"
DANGER_RED = "#ef4444"
DANGER_BG = "#450a0a"
DANGER_BORDER = "#b91c1c"
INFO_BG = "#0c4a6e"


def is_bleak_available() -> bool:
    """Return True if bleak is discoverable in the current environment."""
    return importlib.util.find_spec("bleak") is not None


def parse_ndjson_scan_row(line: str) -> tuple[str, str, str, str, str, str, str]:
    """Convert one NDJSON scan record into a 7-column Treeview row tuple."""
    data = json.loads(line)
    mac = str(data.get("identifier", ""))
    addr_type = str(data.get("addressType", "unknown"))
    rssi = str(data.get("rssi", ""))
    apple = "Yes" if data.get("appleManufacturer") else "No"
    if "nearbyActionType" in data:
        flags = data.get("nearbyActionFlags", 0)
        nerd = f"0x25 (flags=0x{int(flags):02x})"
    else:
        nerd = "-"
    name = str(data.get("localName", ""))
    mfg_len = str(data.get("manufacturerLength", 0))
    return (mac, addr_type, rssi, apple, nerd, name, mfg_len)


def compute_eacs_button_enabled(ack_checked: bool, busy: bool) -> bool:
    """EACS execute button is enabled ONLY when ack is checked and no task is running."""
    return bool(ack_checked) and not bool(busy)


class _PinPromptDialog(tk.Toplevel):
    """Modal masked 6-digit pairing code dialog (never logs PIN)."""

    def __init__(
        self,
        parent: tk.Misc,
        target_label: str,
        on_submit: Callable[[str], None],
        on_cancel: Callable[[], None],
    ) -> None:
        super().__init__(parent)
        self._on_submit = on_submit
        self._on_cancel = on_cancel
        self._resolved = False

        self.title("Pairing Code Required")
        self.configure(bg=BG_CARD)
        self.resizable(False, False)
        self.transient(parent)
        self.grab_set()

        frame = tk.Frame(self, bg=BG_CARD, padx=18, pady=16)
        frame.pack(fill="both", expand=True)

        tk.Label(
            frame,
            text="أدخل رمز الاقتران (6 أرقام) الظاهر على شاشة الجهاز",
            bg=BG_CARD,
            fg=FG_TEXT,
            font=("Segoe UI", 10, "bold"),
        ).pack(anchor="w")

        tk.Label(
            frame,
            text=f"Target: {target_label}",
            bg=BG_CARD,
            fg=FG_MUTED,
            font=("Consolas", 9),
            pady=4,
        ).pack(anchor="w")

        self._pin_var = tk.StringVar()
        self._entry = tk.Entry(
            frame,
            textvariable=self._pin_var,
            show="●",
            width=16,
            justify="center",
            bg=BG_INPUT,
            fg=FG_TEXT,
            insertbackground=FG_TEXT,
            relief="flat",
            font=("Consolas", 16, "bold"),
        )
        self._entry.pack(pady=(8, 4), ipady=6)

        self._err_var = tk.StringVar()
        tk.Label(
            frame,
            textvariable=self._err_var,
            bg=BG_CARD,
            fg=DANGER_RED,
            font=("Segoe UI", 9),
        ).pack(anchor="w", pady=(0, 8))

        btns = tk.Frame(frame, bg=BG_CARD)
        btns.pack(fill="x")
        tk.Button(
            btns,
            text="Cancel",
            command=self._cancel,
            bg=BG_INPUT,
            fg=FG_TEXT,
            activebackground=BORDER_COLOR,
            activeforeground=FG_TEXT,
            relief="flat",
            padx=14,
            pady=6,
            cursor="hand2",
        ).pack(side="right", padx=(8, 0))
        tk.Button(
            btns,
            text="Submit PIN",
            command=self._submit,
            bg=ACCENT_BLUE,
            fg=BG_ROOT,
            activebackground=ACCENT_BLUE_HOVER,
            activeforeground=BG_ROOT,
            relief="flat",
            font=("Segoe UI", 9, "bold"),
            padx=14,
            pady=6,
            cursor="hand2",
        ).pack(side="right")

        self.bind("<Return>", lambda _e: self._submit())
        self.bind("<Escape>", lambda _e: self._cancel())
        self.protocol("WM_DELETE_WINDOW", self._cancel)
        self.after(50, self._entry.focus_set)

    def _submit(self) -> None:
        raw = self._pin_var.get().strip()
        try:
            pin = validate_six_digit_pin(raw)
        except ValueError as exc:
            self._err_var.set(str(exc))
            return
        self._pin_var.set("")
        if not self._resolved:
            self._resolved = True
            self.destroy()
            self._on_submit(pin)

    def _cancel(self) -> None:
        self._pin_var.set("")
        if not self._resolved:
            self._resolved = True
            self.destroy()
            self._on_cancel()


class NearbyRecoveryApp:
    """Main Tkinter desktop application for Nearby Recovery EACS."""

    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title(f"Nearby Recovery EACS — Research GUI (v{__version__})")
        self.root.geometry("1080x760")
        self.root.minsize(960, 680)
        self.root.configure(bg=BG_ROOT)

        self._event_queue: queue.Queue[tuple[str, Any]] = queue.Queue()
        self._busy = False
        self._worker_lock = threading.Lock()
        self._worker_loop: asyncio.AbstractEventLoop | None = None
        self._active_task: asyncio.Task[Any] | None = None
        self._open_pin_futures: list[tuple[asyncio.AbstractEventLoop, asyncio.Future[str]]] = []
        self._closed = False
        self._drain_after_id: str | None = None

        # Shared Tkinter state variables
        self.status_var = tk.StringVar(value="Ready")
        self.probe_filter_var = tk.StringVar(value="nerd")
        self.probe_transport_var = tk.StringVar(value="bleak")
        self.probe_hci_var = tk.StringVar(value="usb:0")
        self.probe_seconds_var = tk.IntVar(value=20)

        self.target_mac_var = tk.StringVar(value="")
        self.addr_type_var = tk.StringVar(value="random")
        self.psm_var = tk.IntVar(value=DEFAULT_BLE_PSM)
        self.l2cap_transport_var = tk.StringVar(value="bumble")
        self.l2cap_hci_var = tk.StringVar(value="usb:0")
        self.auth_hold_var = tk.DoubleVar(value=20.0)
        self.sk_keys_var = tk.StringVar(value="")
        self.verbose_var = tk.BooleanVar(value=True)
        # Keep UsbDk opt-in only (disabled by default): UsbDk 1.0.22 can BSOD Windows 11 BthUSB.
        self.use_usbdk_var = tk.BooleanVar(value=False)
        self.eacs_ack_var = tk.BooleanVar(value=False)

        self._probe_rows: dict[str, str] = {}

        self._configure_styles()
        self._build_ui()
        self.root.protocol("WM_DELETE_WINDOW", self.on_close)
        self._schedule_drain()

    def _configure_styles(self) -> None:
        style = ttk.Style(self.root)
        with contextlib.suppress(tk.TclError):
            style.theme_use("clam")

        style.configure(".", background=BG_ROOT, foreground=FG_TEXT, font=("Segoe UI", 9))
        style.configure("TFrame", background=BG_ROOT)
        style.configure("Card.TFrame", background=BG_CARD)
        style.configure("TLabel", background=BG_CARD, foreground=FG_TEXT)
        style.configure("Muted.TLabel", background=BG_CARD, foreground=FG_MUTED)
        style.configure("Header.TLabel", background=BG_ROOT, foreground=FG_TEXT, font=("Segoe UI", 13, "bold"))

        style.configure(
            "TNotebook",
            background=BG_ROOT,
            borderwidth=0,
            tabmargins=[2, 4, 2, 0],
        )
        style.configure(
            "TNotebook.Tab",
            background=BG_CARD,
            foreground=FG_MUTED,
            padding=[14, 7],
            borderwidth=0,
            font=("Segoe UI", 9, "bold"),
        )
        style.map(
            "TNotebook.Tab",
            background=[("selected", BG_INPUT), ("active", "#273549")],
            foreground=[("selected", ACCENT_BLUE), ("active", FG_TEXT)],
        )

        style.configure(
            "Dark.Treeview",
            background=BG_LOG,
            fieldbackground=BG_LOG,
            foreground=FG_TEXT,
            borderwidth=0,
            rowheight=24,
            font=("Consolas", 9),
        )
        style.configure(
            "Dark.Treeview.Heading",
            background=BG_INPUT,
            foreground=FG_TEXT,
            relief="flat",
            font=("Segoe UI", 9, "bold"),
        )
        style.map(
            "Dark.Treeview",
            background=[("selected", "#0369a1")],
            foreground=[("selected", FG_TEXT)],
        )

        style.configure(
            "Dark.TCheckbutton",
            background=BG_CARD,
            foreground=FG_TEXT,
            font=("Segoe UI", 9),
        )
        style.map("Dark.TCheckbutton", background=[("active", BG_CARD)])

        style.configure(
            "Dark.TRadiobutton",
            background=BG_CARD,
            foreground=FG_TEXT,
            font=("Segoe UI", 9),
        )
        style.map("Dark.TRadiobutton", background=[("active", BG_CARD)])

        style.configure(
            "Dark.TCombobox",
            fieldbackground=BG_INPUT,
            background=BG_INPUT,
            foreground=FG_TEXT,
            arrowcolor=FG_TEXT,
        )
        style.map(
            "Dark.TCombobox",
            fieldbackground=[("readonly", BG_INPUT)],
            foreground=[("readonly", FG_TEXT)],
            selectbackground=[("readonly", BG_INPUT)],
            selectforeground=[("readonly", FG_TEXT)],
        )
        self.root.option_add("*TCombobox*Listbox.background", BG_INPUT)
        self.root.option_add("*TCombobox*Listbox.foreground", FG_TEXT)
        self.root.option_add("*TCombobox*Listbox.selectBackground", ACCENT_BLUE)
        self.root.option_add("*TCombobox*Listbox.selectForeground", BG_ROOT)

    def _make_button(
        self,
        parent: tk.Misc,
        text: str,
        command: Callable[[], None],
        *,
        bg: str = BG_INPUT,
        fg: str = FG_TEXT,
        active_bg: str = BORDER_COLOR,
        bold: bool = False,
        state: str = "normal",
    ) -> tk.Button:
        font = ("Segoe UI", 9, "bold") if bold else ("Segoe UI", 9)
        return tk.Button(
            parent,
            text=text,
            command=command,
            bg=bg,
            fg=fg,
            activebackground=active_bg,
            activeforeground=fg,
            disabledforeground="#64748b",
            relief="flat",
            padx=12,
            pady=6,
            font=font,
            cursor="hand2",
            state=state,
        )

    def _make_entry(self, parent: tk.Misc, textvariable: tk.Variable, width: int = 22) -> tk.Entry:
        return tk.Entry(
            parent,
            textvariable=textvariable,
            width=width,
            bg=BG_INPUT,
            fg=FG_TEXT,
            insertbackground=FG_TEXT,
            relief="flat",
            font=("Consolas", 10),
        )

    def _build_ui(self) -> None:
        # 1. Header bar
        header = tk.Frame(self.root, bg=BG_ROOT, padx=14, pady=10)
        header.pack(fill="x")

        title_box = tk.Frame(header, bg=BG_ROOT)
        title_box.pack(side="left")
        tk.Label(
            title_box,
            text="Nearby Recovery EACS — Research GUI",
            bg=BG_ROOT,
            fg=FG_TEXT,
            font=("Segoe UI", 13, "bold"),
        ).pack(side="left")
        tk.Label(
            title_box,
            text=f"  v{__version__}",
            bg=BG_ROOT,
            fg=ACCENT_BLUE,
            font=("Consolas", 10, "bold"),
        ).pack(side="left", pady=(2, 0))

        badges = tk.Frame(header, bg=BG_ROOT)
        badges.pack(side="right")
        self._add_badge(badges, "Bleak (WinRT)", is_bleak_available())
        self._add_badge(badges, "Bumble (L2CAP)", is_bumble_available())
        self._add_badge(badges, "UsbDk", is_usbdk_installed())
        self._add_badge(badges, "BlueZ (L2CAP)", is_bluez_l2cap_supported())

        # 2. Main content split: Notebook (top) + Live Log (bottom)
        body = tk.Frame(self.root, bg=BG_ROOT, padx=14)
        body.pack(fill="both", expand=True)

        self.notebook = ttk.Notebook(body)
        self.notebook.pack(fill="both", expand=True)

        self._build_probe_tab()
        self._build_basicconfig_tab()
        self._build_eacs_tab()

        # 3. Bottom Live Log Panel
        log_card = tk.Frame(self.root, bg=BG_CARD, padx=10, pady=8)
        log_card.pack(fill="both", expand=False, padx=14, pady=(8, 4))

        log_hdr = tk.Frame(log_card, bg=BG_CARD)
        log_hdr.pack(fill="x", pady=(0, 4))
        tk.Label(
            log_hdr,
            text="Live Log / السجل المباشر",
            bg=BG_CARD,
            fg=FG_TEXT,
            font=("Segoe UI", 9, "bold"),
        ).pack(side="left")

        self._make_button(log_hdr, "مسح السجل (Clear)", self._clear_log).pack(side="right", padx=(6, 0))
        self._make_button(log_hdr, "نسخ السجل (Copy)", self._copy_log).pack(side="right", padx=(6, 0))
        self._make_button(
            log_hdr,
            "فحص البيئة (Env Check)",
            self._run_env_check,
            bg=BG_INPUT,
        ).pack(side="right")

        log_body = tk.Frame(log_card, bg=BG_LOG)
        log_body.pack(fill="both", expand=True)
        self.log_text = tk.Text(
            log_body,
            height=9,
            bg=BG_LOG,
            fg="#e2e8f0",
            insertbackground=FG_TEXT,
            relief="flat",
            font=("Consolas", 9),
            wrap="word",
            state="disabled",
        )
        log_scroll = ttk.Scrollbar(log_body, orient="vertical", command=self.log_text.yview)
        self.log_text.configure(yscrollcommand=log_scroll.set)
        self.log_text.pack(side="left", fill="both", expand=True)
        log_scroll.pack(side="right", fill="y")

        # 4. Status bar
        status_bar = tk.Frame(self.root, bg="#020617", padx=14, pady=5)
        status_bar.pack(fill="x", side="bottom")
        tk.Label(
            status_bar,
            textvariable=self.status_var,
            bg="#020617",
            fg=FG_MUTED,
            font=("Consolas", 9),
        ).pack(side="left")

        self.append_log("GUI initialized. Bluetooth has NOT been initialized.")

    def _add_badge(self, parent: tk.Misc, label: str, ok: bool) -> None:
        dot_color = SUCCESS_GREEN if ok else "#64748b"
        text = f"● {label}: {'OK' if ok else 'N/A'}"
        tk.Label(
            parent,
            text=text,
            bg=BG_CARD,
            fg=dot_color,
            padx=7,
            pady=4,
            font=("Consolas", 8, "bold"),
        ).pack(side="left", padx=(6, 0))

    def _build_probe_tab(self) -> None:
        tab = tk.Frame(self.notebook, bg=BG_CARD, padx=14, pady=12)
        self.notebook.add(tab, text="  BLE Probe (المسح السلبي)  ")

        controls = tk.Frame(tab, bg=BG_CARD)
        controls.pack(fill="x", pady=(0, 8))

        tk.Label(controls, text="الفلتر:", bg=BG_CARD, fg=FG_TEXT).pack(side="left")
        for val, text in (
            ("nerd", "Nearby Recovery (0x25)"),
            ("apple", "Apple فقط"),
            ("all", "الكل"),
        ):
            ttk.Radiobutton(
                controls,
                text=text,
                value=val,
                variable=self.probe_filter_var,
                style="Dark.TRadiobutton",
            ).pack(side="left", padx=(8, 4))

        tk.Label(controls, text="   الناقل:", bg=BG_CARD, fg=FG_TEXT).pack(side="left", padx=(10, 4))
        ttk.Combobox(
            controls,
            textvariable=self.probe_transport_var,
            values=("bleak", "bumble"),
            state="readonly",
            width=9,
            style="Dark.TCombobox",
        ).pack(side="left")

        tk.Label(controls, text="  HCI:", bg=BG_CARD, fg=FG_MUTED).pack(side="left", padx=(8, 4))
        self._make_entry(controls, self.probe_hci_var, width=8).pack(side="left")

        tk.Label(controls, text="  المدة (ث):", bg=BG_CARD, fg=FG_TEXT).pack(side="left", padx=(10, 4))
        tk.Spinbox(
            controls,
            from_=1,
            to=120,
            textvariable=self.probe_seconds_var,
            width=5,
            bg=BG_INPUT,
            fg=FG_TEXT,
            buttonbackground=BG_INPUT,
            relief="flat",
            font=("Consolas", 10),
        ).pack(side="left")

        btn_row = tk.Frame(tab, bg=BG_CARD)
        btn_row.pack(fill="x", pady=(0, 10))
        self.btn_probe_start = self._make_button(
            btn_row,
            "بدء المسح (Start Scan)",
            self._start_probe_scan,
            bg=ACCENT_BLUE,
            fg=BG_ROOT,
            active_bg=ACCENT_BLUE_HOVER,
            bold=True,
        )
        self.btn_probe_start.pack(side="left")

        self.btn_probe_stop = self._make_button(
            btn_row,
            "إيقاف (Stop)",
            self._cancel_active_task,
            bg=WARNING_AMBER,
            fg=BG_ROOT,
            active_bg="#d97706",
            bold=True,
            state="disabled",
        )
        self.btn_probe_stop.pack(side="left", padx=(8, 0))

        self._make_button(
            btn_row,
            "اختبار المحلل (Test Parser)",
            self._run_parser_test,
        ).pack(side="left", padx=(8, 0))

        self._make_button(
            btn_row,
            "مسح الجدول (Clear)",
            self._clear_probe_table,
        ).pack(side="left", padx=(8, 0))

        tk.Label(
            btn_row,
            text="انقر على أي صف لاختيار عنوان MAC الهدف؛ انقر مرتين للنسخ.",
            bg=BG_CARD,
            fg=FG_MUTED,
            font=("Segoe UI", 8),
        ).pack(side="right")

        tree_frame = tk.Frame(tab, bg=BG_LOG)
        tree_frame.pack(fill="both", expand=True)

        cols = ("MAC", "Type", "RSSI", "Apple", "NeRD 0x25", "Name", "Len")
        self.probe_tree = ttk.Treeview(
            tree_frame,
            columns=cols,
            show="headings",
            style="Dark.Treeview",
            selectmode="browse",
        )
        widths = {"MAC": 155, "Type": 115, "RSSI": 60, "Apple": 60, "NeRD 0x25": 150, "Name": 190, "Len": 55}
        for col in cols:
            self.probe_tree.heading(col, text=col)
            self.probe_tree.column(col, width=widths[col], anchor="center" if col in ("RSSI", "Apple", "Len") else "w")

        vsb = ttk.Scrollbar(tree_frame, orient="vertical", command=self.probe_tree.yview)
        self.probe_tree.configure(yscrollcommand=vsb.set)
        self.probe_tree.pack(side="left", fill="both", expand=True)
        vsb.pack(side="right", fill="y")

        self.probe_tree.bind("<<TreeviewSelect>>", self._on_probe_row_selected)
        self.probe_tree.bind("<Double-1>", self._on_probe_row_double_click)

    def _build_l2cap_settings_form(self, parent: tk.Misc) -> None:
        form = tk.Frame(parent, bg=BG_CARD)
        form.pack(fill="x", pady=(0, 10))

        # Row 0: Target MAC, Addr Type, PSM
        tk.Label(form, text="Target MAC:", bg=BG_CARD, fg=FG_TEXT).grid(row=0, column=0, sticky="w", pady=4)
        self._make_entry(form, self.target_mac_var, width=22).grid(row=0, column=1, sticky="w", padx=(6, 16), pady=4)

        tk.Label(form, text="Addr Type:", bg=BG_CARD, fg=FG_TEXT).grid(row=0, column=2, sticky="w", pady=4)
        ttk.Combobox(
            form,
            textvariable=self.addr_type_var,
            values=("random", "public"),
            state="readonly",
            width=10,
            style="Dark.TCombobox",
        ).grid(row=0, column=3, sticky="w", padx=(6, 16), pady=4)

        tk.Label(form, text="PSM:", bg=BG_CARD, fg=FG_TEXT).grid(row=0, column=4, sticky="w", pady=4)
        self._make_entry(form, self.psm_var, width=7).grid(row=0, column=5, sticky="w", padx=(6, 12), pady=4)

        ttk.Checkbutton(
            form,
            text="Use UsbDk (تحذير: قد يسبب BSOD على Win11)",
            variable=self.use_usbdk_var,
            style="Dark.TCheckbutton",
        ).grid(row=0, column=6, sticky="w", padx=(4, 0))

        # Row 1: Transport, HCI, SK Keys, Verbose
        tk.Label(form, text="L2CAP Transport:", bg=BG_CARD, fg=FG_TEXT).grid(row=1, column=0, sticky="w", pady=4)
        ttk.Combobox(
            form,
            textvariable=self.l2cap_transport_var,
            values=("bumble", "bluez"),
            state="readonly",
            width=10,
            style="Dark.TCombobox",
        ).grid(row=1, column=1, sticky="w", padx=(6, 16), pady=4)

        tk.Label(form, text="HCI Spec:", bg=BG_CARD, fg=FG_TEXT).grid(row=1, column=2, sticky="w", pady=4)
        self._make_entry(form, self.l2cap_hci_var, width=12).grid(row=1, column=3, sticky="w", padx=(6, 16), pady=4)

        tk.Label(form, text="--sk-keys (اختياري):", bg=BG_CARD, fg=FG_MUTED).grid(row=1, column=4, sticky="w", pady=4)
        self._make_entry(form, self.sk_keys_var, width=14).grid(row=1, column=5, sticky="w", padx=(6, 12), pady=4)

        ttk.Checkbutton(
            form,
            text="Verbose",
            variable=self.verbose_var,
            style="Dark.TCheckbutton",
        ).grid(row=1, column=6, sticky="w", padx=(4, 0))

    def _build_basicconfig_tab(self) -> None:
        tab = tk.Frame(self.notebook, bg=BG_CARD, padx=14, pady=12)
        self.notebook.add(tab, text="  BasicConfig (قراءة الإعدادات)  ")

        banner = tk.Label(
            tab,
            text=(
                "ملاحظة النقل على Windows: بلوتوث Windows المدمج (WinRT) يدعم المسح فقط؛ "
                "أما فتح قناة BLE L2CAP CoC (PSM 130) بشكل آمن فيتطلب دونجل USB خارجي بتعريف WinUSB (--transport bumble) "
                "أو التشغيل داخل Linux / Ubuntu VM (--transport bluez). تحذير: لا تستخدم UsbDk 1.0.22 على بطاقة بلوتوث Windows 11 المدمجة لأنه يسبب BSOD (WDF_VIOLATION)."
            ),
            bg=INFO_BG,
            fg="#e0f2fe",
            justify="left",
            wraplength=880,
            padx=12,
            pady=8,
            font=("Segoe UI", 9),
        )
        banner.pack(fill="x", pady=(0, 10))

        self._build_l2cap_settings_form(tab)

        hold_row = tk.Frame(tab, bg=BG_CARD)
        hold_row.pack(fill="x", pady=(0, 10))
        tk.Label(hold_row, text="Auth-Probe Hold (ثانية):", bg=BG_CARD, fg=FG_MUTED).pack(side="left")
        self._make_entry(hold_row, self.auth_hold_var, width=7).pack(side="left", padx=(6, 16))

        self.btn_auth_probe = self._make_button(
            hold_row,
            "Auth Probe (بدون PIN)",
            self._start_auth_probe,
            bg=BG_INPUT,
            bold=True,
        )
        self.btn_auth_probe.pack(side="left")

        self.btn_bc_read = self._make_button(
            hold_row,
            "قراءة BasicConfig (يتطلب PIN)",
            self._start_basicconfig_read,
            bg=ACCENT_BLUE,
            fg=BG_ROOT,
            active_bg=ACCENT_BLUE_HOVER,
            bold=True,
        )
        self.btn_bc_read.pack(side="left", padx=(8, 0))

        self.btn_bc_cancel = self._make_button(
            hold_row,
            "إلغاء العملية (Cancel)",
            self._cancel_active_task,
            bg=WARNING_AMBER,
            fg=BG_ROOT,
            bold=True,
            state="disabled",
        )
        self.btn_bc_cancel.pack(side="left", padx=(8, 0))

        tk.Label(
            tab,
            text="ملخص BasicConfig المُستلم (Whitelisted Read-Only):",
            bg=BG_CARD,
            fg=FG_TEXT,
            font=("Segoe UI", 9, "bold"),
        ).pack(anchor="w", pady=(4, 4))

        self.bc_output_text = tk.Text(
            tab,
            height=9,
            bg=BG_LOG,
            fg="#a7f3d0",
            relief="flat",
            font=("Consolas", 10),
            state="disabled",
        )
        self.bc_output_text.pack(fill="both", expand=True)

    def _build_eacs_tab(self) -> None:
        tab = tk.Frame(self.notebook, bg=BG_CARD, padx=14, pady=12)
        self.notebook.add(tab, text="  EACS (مسح تجريبي محمي)  ")

        warn = tk.Frame(tab, bg=DANGER_BG, highlightbackground=DANGER_BORDER, highlightthickness=1, padx=12, pady=10)
        warn.pack(fill="x", pady=(0, 12))
        tk.Label(
            warn,
            text=(
                "تحذير خطر فقدان البيانات (Destructive Experiment):\n"
                "• يرسل هذا التبويب أمر Erase All Content and Settings (EACS) مرة واحدة فقط عند تطابق الشروط.\n"
                "• الحالة الوحيدة الموثقة هي iPad16,1 على iPadOS 18.6.2 — لا ضمان للنجاح أو بقاء الإصدار على أجهزة أخرى.\n"
                "• لا يتجاوز قفل التنشيط (Activation Lock / iCloud)، ولا يعيد المحاولة تلقائياً عند انتهاء المهلة."
            ),
            bg=DANGER_BG,
            fg="#fecaca",
            justify="left",
            wraplength=880,
            font=("Segoe UI", 9),
        ).pack(anchor="w")

        self._build_l2cap_settings_form(tab)

        ack_frame = tk.Frame(tab, bg=BG_CARD, pady=6)
        ack_frame.pack(fill="x")
        ttk.Checkbutton(
            ack_frame,
            text="أقرّ بالمخاطر وأوافق على تنفيذ أمر مسح غير مدعوم (--ack-unsupported-erase)",
            variable=self.eacs_ack_var,
            command=self._sync_control_states,
            style="Dark.TCheckbutton",
        ).pack(anchor="w")

        btn_row = tk.Frame(tab, bg=BG_CARD, pady=8)
        btn_row.pack(fill="x")

        self.btn_eacs_execute = self._make_button(
            btn_row,
            "تنفيذ EACS لمرة واحدة",
            self._start_eacs_execute,
            bg=DANGER_RED,
            fg=FG_TEXT,
            active_bg=DANGER_BORDER,
            bold=True,
            state="disabled",
        )
        self.btn_eacs_execute.pack(side="left")

        self._make_button(
            btn_row,
            "اختبار بوابات الحماية (Guard Selftest)",
            self._run_guard_test,
        ).pack(side="left", padx=(8, 0))

        self.btn_eacs_cancel = self._make_button(
            btn_row,
            "إلغاء العملية (Cancel)",
            self._cancel_active_task,
            bg=WARNING_AMBER,
            fg=BG_ROOT,
            bold=True,
            state="disabled",
        )
        self.btn_eacs_cancel.pack(side="left", padx=(8, 0))

    def _sync_control_states(self) -> None:
        idle = not self._busy
        self.btn_probe_start.configure(state="normal" if idle else "disabled")
        self.btn_probe_stop.configure(state="normal" if self._busy else "disabled")
        self.btn_auth_probe.configure(state="normal" if idle else "disabled")
        self.btn_bc_read.configure(state="normal" if idle else "disabled")
        self.btn_bc_cancel.configure(state="normal" if self._busy else "disabled")
        eacs_on = compute_eacs_button_enabled(self.eacs_ack_var.get(), self._busy)
        self.btn_eacs_execute.configure(state="normal" if eacs_on else "disabled")
        self.btn_eacs_cancel.configure(state="normal" if self._busy else "disabled")

    def append_log(self, message: str) -> None:
        ts = datetime.now().strftime("%H:%M:%S")
        self.log_text.configure(state="normal")
        self.log_text.insert("end", f"[{ts}] {message}\n")
        self.log_text.see("end")
        self.log_text.configure(state="disabled")

    def _clear_log(self) -> None:
        self.log_text.configure(state="normal")
        self.log_text.delete("1.0", "end")
        self.log_text.configure(state="disabled")

    def _copy_log(self) -> None:
        content = self.log_text.get("1.0", "end").strip()
        if not content:
            return
        self.root.clipboard_clear()
        self.root.clipboard_append(content)
        self.status_var.set("Log copied to clipboard.")

    def _set_bc_output(self, summary: dict[str, Any]) -> None:
        self.bc_output_text.configure(state="normal")
        self.bc_output_text.delete("1.0", "end")
        self.bc_output_text.insert("end", json.dumps(summary, indent=2, ensure_ascii=False))
        self.bc_output_text.configure(state="disabled")

    def _clear_probe_table(self) -> None:
        self._probe_rows.clear()
        for item_id in self.probe_tree.get_children():
            self.probe_tree.delete(item_id)

    def _upsert_probe_row(self, ndjson_line: str) -> None:
        row = parse_ndjson_scan_row(ndjson_line)
        mac = row[0]
        if mac in self._probe_rows:
            self.probe_tree.item(self._probe_rows[mac], values=row)
        else:
            iid = self.probe_tree.insert("", "end", values=row)
            self._probe_rows[mac] = iid

    def _on_probe_row_selected(self, _event: Any) -> None:
        sel = self.probe_tree.selection()
        if not sel:
            return
        values = self.probe_tree.item(sel[0], "values")
        if not values:
            return
        mac = str(values[0])
        addr_type = str(values[1]).lower()
        self.target_mac_var.set(mac)
        if addr_type in ("random", "public"):
            self.addr_type_var.set(addr_type)
        self.status_var.set(f"Selected target: {mac}")

    def _on_probe_row_double_click(self, _event: Any) -> None:
        sel = self.probe_tree.selection()
        if not sel:
            return
        values = self.probe_tree.item(sel[0], "values")
        if not values:
            return
        mac = str(values[0])
        self.root.clipboard_clear()
        self.root.clipboard_append(mac)
        self.status_var.set(f"Copied MAC to clipboard: {mac}")

    def _run_env_check(self) -> None:
        def _has(name: str) -> bool:
            return importlib.util.find_spec(name) is not None

        info = {
            "version": __version__,
            "platform": sys.platform,
            "system": platform.system(),
            "release": platform.release(),
            "python": platform.python_version(),
            "modules": {
                "cryptography": _has("cryptography"),
                "srptools": _has("srptools"),
                "bleak": is_bleak_available(),
                "bumble": is_bumble_available(),
                "pytest": _has("pytest"),
            },
            "transports": {
                "bleak_scan": is_bleak_available(),
                "bumble_l2cap": is_bumble_available(),
                "usbdk_installed": is_usbdk_installed(),
                "bluez_l2cap": is_bluez_l2cap_supported(),
            },
        }
        self.append_log("Environment check:\n" + json.dumps(info, indent=2))
        self.status_var.set("Environment check completed (Bluetooth not initialized).")

    def _run_parser_test(self) -> None:
        try:
            count = run_parser_selftest()
            msg = f"{count} parser boundary/filter cases passed; Bluetooth not initialized."
            self.append_log(msg)
            self.status_var.set(msg)
        except AssertionError as exc:
            self.append_log(f"Parser test FAILED: {exc}")
            messagebox.showerror("Test Parser", str(exc))

    def _run_guard_test(self) -> None:
        try:
            run_guard_selftest()
            msg = "Offline config/command guard tests passed; no Bluetooth transport initialized."
            self.append_log(msg)
            self.status_var.set(msg)
        except AssertionError as exc:
            self.append_log(f"Guard selftest FAILED: {exc}")
            messagebox.showerror("Guard Selftest", str(exc))

    def _launch_worker(self, status_text: str, coro_factory: Callable[[], Coroutine[Any, Any, Any]]) -> None:
        if self._busy:
            messagebox.showwarning("Busy", "Another Bluetooth/L2CAP operation is already running.")
            return
        self._busy = True
        self.status_var.set(status_text)
        self._sync_control_states()

        def _runner() -> None:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            try:
                task = loop.create_task(coro_factory())
                with self._worker_lock:
                    self._worker_loop = loop
                    self._active_task = task
                loop.run_until_complete(task)
            except asyncio.CancelledError:
                self._event_queue.put(("log", "Operation cancelled by user."))
                self._event_queue.put(("status", "Cancelled"))
            except asyncio.TimeoutError:
                self._event_queue.put(
                    (
                        "error",
                        "Deadline reached (120s); disconnected. Do NOT retry automatically.",
                    )
                )
            except BaseException as exc:
                self._event_queue.put(("error", str(exc)))
            finally:
                with self._worker_lock:
                    self._active_task = None
                    self._worker_loop = None
                with contextlib.suppress(Exception):
                    loop.close()
                self._event_queue.put(("done", None))

        threading.Thread(target=_runner, daemon=True).start()

    def _cancel_active_task(self) -> None:
        with self._worker_lock:
            loop = self._worker_loop
            task = self._active_task
        if loop is not None and task is not None and not task.done():
            loop.call_soon_threadsafe(task.cancel)
        for p_loop, fut in list(self._open_pin_futures):
            if not fut.done():
                with contextlib.suppress(Exception):
                    p_loop.call_soon_threadsafe(fut.set_exception, ValueError("Pairing cancelled"))

    async def _gui_pin_provider(self, target: str) -> str:
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[str] = loop.create_future()
        self._open_pin_futures.append((loop, fut))
        self._event_queue.put(("pin_request", (target, loop, fut)))
        try:
            return await fut
        finally:
            with contextlib.suppress(ValueError):
                self._open_pin_futures.remove((loop, fut))

    def _start_probe_scan(self) -> None:
        try:
            seconds = int(self.probe_seconds_var.get())
        except (tk.TclError, ValueError):
            messagebox.showerror("Invalid Duration", "Seconds must be an integer between 1 and 120.")
            return
        if not 1 <= seconds <= 120:
            messagebox.showerror("Invalid Duration", "Seconds must be between 1 and 120.")
            return

        filt = self.probe_filter_var.get()
        show_all = filt == "all"
        nerd_only = filt == "nerd"
        transport = self.probe_transport_var.get()
        hci_spec = self.probe_hci_var.get().strip() or "usb:0"

        self._clear_probe_table()

        def _emit(line: str) -> None:
            self._event_queue.put(("scan_line", line))

        def _log(msg: str) -> None:
            self._event_queue.put(("log", msg))

        async def _job() -> None:
            if transport == "bleak":
                recv, emit = await scan_bleak(
                    seconds=seconds,
                    show_all=show_all,
                    nerd_only=nerd_only,
                    emit_line=_emit,
                    log_fn=_log,
                )
            else:
                recv, emit = await scan_bumble(
                    hci_spec=hci_spec,
                    seconds=seconds,
                    show_all=show_all,
                    nerd_only=nerd_only,
                    use_usbdk=bool(self.use_usbdk_var.get()),
                    emit_line=_emit,
                    log_fn=_log,
                )
            self._event_queue.put(("status", f"Scan finished (received={recv}, emitted={emit})"))

        self._launch_worker(f"Scanning via {transport} ({seconds}s)...", _job)

    def _parse_l2cap_inputs(self) -> tuple[str, str, int, str, str, SKEnvelopeKeys | None, bool] | None:
        try:
            target = _validate_ble_address(self.target_mac_var.get())
            addr_type = self.addr_type_var.get()
            psm = int(self.psm_var.get())
            if not 1 <= psm <= 65535:
                raise ValueError(f"PSM out of range: {psm}")
            transport_name = self.l2cap_transport_var.get()
            hci_spec = self.l2cap_hci_var.get().strip() or "usb:0"
            raw_keys = self.sk_keys_var.get().strip()
            keys = SKEnvelopeKeys.parse(raw_keys) if raw_keys else None
            verbose = bool(self.verbose_var.get())
        except (tk.TclError, ValueError) as exc:
            messagebox.showerror("Invalid Parameters", str(exc))
            return None

        if not _check_transport_prereqs(transport_name):
            messagebox.showerror(
                "Transport Unavailable",
                f"Transport '{transport_name}' is not available on {sys.platform}.\n"
                "On Windows, BLE L2CAP CoC requires '--transport bumble' with a WinUSB dongle, "
                "or running inside WSL2 / Linux.",
            )
            return None

        return target, addr_type, psm, transport_name, hci_spec, keys, verbose

    def _start_auth_probe(self) -> None:
        parsed = self._parse_l2cap_inputs()
        if parsed is None:
            return
        target, addr_type, psm, transport_name, hci_spec, _, verbose = parsed
        try:
            hold = float(self.auth_hold_var.get())
            if hold < 0:
                raise ValueError("Hold seconds must be >= 0")
        except (tk.TclError, ValueError) as exc:
            messagebox.showerror("Invalid Hold Duration", str(exc))
            return

        transport = _build_l2cap_transport(
            transport_name=transport_name,
            address=target,
            addr_type=addr_type,
            psm=psm,
            hci_spec=hci_spec,
            use_usbdk=bool(self.use_usbdk_var.get()),
        )

        async def _job() -> None:
            await asyncio.wait_for(
                run_auth_probe_flow(
                    transport,
                    hold_seconds=hold,
                    verbose=verbose,
                    log_fn=lambda m: self._event_queue.put(("log", m)),
                ),
                timeout=HARD_DEADLINE_SECONDS,
            )
            self._event_queue.put(("status", "Auth probe completed without submitting PIN."))

        self._launch_worker(f"Auth probe -> {target} (PSM {psm})...", _job)

    def _start_basicconfig_read(self) -> None:
        parsed = self._parse_l2cap_inputs()
        if parsed is None:
            return
        target, addr_type, psm, transport_name, hci_spec, keys, verbose = parsed
        transport = _build_l2cap_transport(
            transport_name=transport_name,
            address=target,
            addr_type=addr_type,
            psm=psm,
            hci_spec=hci_spec,
            use_usbdk=bool(self.use_usbdk_var.get()),
        )

        async def _job() -> None:
            summary = await asyncio.wait_for(
                run_basicconfig_read_flow(
                    transport,
                    pin_provider=lambda: self._gui_pin_provider(target),
                    envelope_keys=keys,
                    verbose=verbose,
                    log_fn=lambda m: self._event_queue.put(("log", m)),
                ),
                timeout=HARD_DEADLINE_SECONDS,
            )
            self._event_queue.put(("basicconfig_summary", summary))
            self._event_queue.put(("status", "BasicConfig received (read-only)."))

        self._launch_worker(f"Reading BasicConfig -> {target}...", _job)

    def _start_eacs_execute(self) -> None:
        if not self.eacs_ack_var.get():
            messagebox.showerror("Authorization Required", "Please check the acknowledgement box first.")
            return
        parsed = self._parse_l2cap_inputs()
        if parsed is None:
            return
        target, addr_type, psm, transport_name, hci_spec, keys, verbose = parsed

        confirmed = messagebox.askyesno(
            "Confirm Destructive Experimental EACS",
            f"Target: {target} (PSM {psm}, transport={transport_name})\n\n"
            "سيؤدي هذا الإجراء إلى إرسال أمر مسح جميع المحتويات والإعدادات (EACS) مرة واحدة.\n"
            "قد يفشل الجهاز أو يدخل قفل التنشيط (Activation Lock) بدون ضمان لبقاء النظام.\n\n"
            "هل تريد المتابعة؟",
            icon="warning",
        )
        if not confirmed:
            self.append_log("EACS execution cancelled before connecting.")
            return

        transport = _build_l2cap_transport(
            transport_name=transport_name,
            address=target,
            addr_type=addr_type,
            psm=psm,
            hci_spec=hci_spec,
            use_usbdk=bool(self.use_usbdk_var.get()),
        )

        async def _job() -> None:
            summary, state = await asyncio.wait_for(
                run_eacs_flow(
                    transport,
                    pin_provider=lambda: self._gui_pin_provider(target),
                    envelope_keys=keys,
                    verbose=verbose,
                    log_fn=lambda m: self._event_queue.put(("log", m)),
                ),
                timeout=HARD_DEADLINE_SECONDS,
            )
            self._event_queue.put(("basicconfig_summary", summary))
            self._event_queue.put(("status", f"EACS finished: {state}"))

        self._launch_worker(f"Executing single EACS -> {target}...", _job)

    def _schedule_drain(self) -> None:
        if not self._closed:
            self._drain_after_id = self.root.after(80, self._drain_queue)

    def _drain_queue(self) -> None:
        if self._closed:
            return
        while True:
            try:
                kind, payload = self._event_queue.get_nowait()
            except queue.Empty:
                break

            if kind == "log":
                self.append_log(str(payload))
            elif kind == "status":
                self.status_var.set(str(payload))
            elif kind == "scan_line":
                try:
                    self._upsert_probe_row(str(payload))
                except Exception as exc:
                    self.append_log(f"Scan row parse error: {exc}")
                self.append_log(str(payload))
            elif kind == "basicconfig_summary":
                self._set_bc_output(payload)
            elif kind == "pin_request":
                target, loop, fut = payload

                def _resolve(pin: str, _loop: asyncio.AbstractEventLoop = loop, _fut: asyncio.Future[str] = fut) -> None:
                    if not _fut.done():
                        _loop.call_soon_threadsafe(_fut.set_result, pin)

                def _abort(_loop: asyncio.AbstractEventLoop = loop, _fut: asyncio.Future[str] = fut) -> None:
                    if not _fut.done():
                        _loop.call_soon_threadsafe(_fut.set_exception, ValueError("Pairing cancelled by user"))

                _PinPromptDialog(self.root, target, _resolve, _abort)
            elif kind == "error":
                self.append_log(f"ERROR: {payload}")
                self.status_var.set(f"Error: {payload}")
                messagebox.showerror("Operation Error", str(payload))
            elif kind == "done":
                self._busy = False
                self._sync_control_states()

        self._schedule_drain()

    def on_close(self) -> None:
        self._closed = True
        if self._drain_after_id is not None:
            with contextlib.suppress(tk.TclError):
                self.root.after_cancel(self._drain_after_id)
            self._drain_after_id = None
        self._cancel_active_task()
        with contextlib.suppress(tk.TclError):
            self.root.destroy()


def launch_gui() -> int:
    """Create the Tk root window, start NearbyRecoveryApp, and run the UI loop."""
    if sys.platform == "win32":
        with contextlib.suppress(Exception):
            import ctypes

            ctypes.windll.shcore.SetProcessDpiAwareness(1)
    root = tk.Tk()
    NearbyRecoveryApp(root)
    root.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(launch_gui())
