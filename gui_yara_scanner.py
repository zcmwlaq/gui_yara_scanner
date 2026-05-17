#!/usr/bin/env python3
"""Tkinter GUI YARA scanner for files and Windows process memory."""

from __future__ import annotations

import csv
import ctypes
from concurrent.futures import ThreadPoolExecutor, as_completed
from ctypes import wintypes
import importlib.metadata
import os
import queue
import re
import sys
import threading
import time
import traceback
import zipfile
from dataclasses import dataclass
from pathlib import Path
from xml.sax.saxutils import escape as xml_escape
from tkinter import (
    BOTH,
    END,
    HORIZONTAL,
    LEFT,
    RIGHT,
    VERTICAL,
    W,
    BooleanVar,
    DoubleVar,
    IntVar,
    StringVar,
    Tk,
    filedialog,
    messagebox,
    ttk,
)

YARA_IMPORT_ERROR: Exception | None = None
YARA_DLL_HINT = (
    "yara-python 不可用，常见原因是装了错误的 yara 包，或 libyara.dll 依赖缺失。\n\n"
    "优先修复方式：\n"
    "1. python -m pip uninstall yara\n"
    "2. python -m pip install --upgrade --force-reinstall yara-python\n\n"
    "如果仍提示 libyara.dll：\n"
    "修复方式之一：\n"
    "1. 下载与系统位数匹配的 Windows YARA release 包。\n"
    "2. 将 libyara.dll 放到 gui_yara_scanner.py 同目录，或放到 Python 的 DLLs 目录。\n"
    "3. 安装 DLL 所需的 Microsoft Visual C++ 运行库。\n"
    "4. 重新启动程序。\n\n"
    "如果使用 Python 3.13/Anaconda 遇到 wheel 兼容问题，建议改用 Python 3.12 "
    "创建虚拟环境后安装 yara-python。"
)


def _add_yara_dll_search_paths() -> None:
    """Allow local libyara.dll deployments without modifying PATH globally."""
    if os.name != "nt" or not hasattr(os, "add_dll_directory"):
        return

    base_dir = Path(__file__).resolve().parent
    candidates = [
        base_dir,
        base_dir / "windows" / "vs2019" / "x64" / "Release",
        base_dir / "windows" / "vs2019" / "Release",
        base_dir / "windows" / "vs2017" / "x64" / "Release",
        base_dir / "windows" / "vs2017" / "Release",
        base_dir / "windows" / "vs2015" / "x64" / "Release",
        base_dir / "windows" / "vs2015" / "Release",
    ]
    for path in candidates:
        if path.exists():
            try:
                os.add_dll_directory(str(path))
            except OSError:
                pass


_add_yara_dll_search_paths()

try:
    import yara
except Exception as exc:  # pragma: no cover - shown in the GUI at runtime.
    yara = None
    YARA_IMPORT_ERROR = exc

try:
    import psutil
except Exception:  # pragma: no cover - process list fallback is limited.
    psutil = None


RULE_EXTENSIONS = {".yar", ".yara"}
DEFAULT_CHUNK_SIZE = 64 * 1024
CHUNK_OVERLAP = 4096
UI_EVENT_BUDGET = 250
UI_ROW_INSERT_BUDGET = 500


@dataclass(frozen=True)
class RuleDisplay:
    namespace: str
    rule: str
    source: str
    display_name: str


@dataclass(frozen=True)
class FileTarget:
    path: str


@dataclass(frozen=True)
class ProcessTarget:
    pid: int
    name: str


@dataclass(frozen=True)
class ScanRow:
    target_type: str
    target: str
    rule_source: str
    rule: str
    string_id: str
    matched_data: str
    offset_type: str
    offset: str


class WindowsMemoryReader:
    PROCESS_QUERY_INFORMATION = 0x0400
    PROCESS_VM_READ = 0x0010
    MEM_COMMIT = 0x1000
    PAGE_GUARD = 0x100
    PAGE_NOACCESS = 0x01
    PAGE_EXECUTE = 0x10
    PAGE_EXECUTE_READ = 0x20
    PAGE_EXECUTE_READWRITE = 0x40
    PAGE_EXECUTE_WRITECOPY = 0x80
    EXECUTE_FLAGS = {
        PAGE_EXECUTE,
        PAGE_EXECUTE_READ,
        PAGE_EXECUTE_READWRITE,
        PAGE_EXECUTE_WRITECOPY,
    }

    class MEMORY_BASIC_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("BaseAddress", ctypes.c_void_p),
            ("AllocationBase", ctypes.c_void_p),
            ("AllocationProtect", wintypes.DWORD),
            ("RegionSize", ctypes.c_size_t),
            ("State", wintypes.DWORD),
            ("Protect", wintypes.DWORD),
            ("Type", wintypes.DWORD),
        ]

    def __init__(self) -> None:
        if os.name != "nt":
            raise RuntimeError("内存扫描当前仅实现 Windows VirtualQueryEx/ReadProcessMemory。")
        self.kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        self.kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        self.kernel32.OpenProcess.restype = wintypes.HANDLE
        self.kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        self.kernel32.CloseHandle.restype = wintypes.BOOL
        self.kernel32.VirtualQueryEx.argtypes = [
            wintypes.HANDLE,
            ctypes.c_void_p,
            ctypes.POINTER(self.MEMORY_BASIC_INFORMATION),
            ctypes.c_size_t,
        ]
        self.kernel32.VirtualQueryEx.restype = ctypes.c_size_t
        self.kernel32.ReadProcessMemory.argtypes = [
            wintypes.HANDLE,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_size_t,
            ctypes.POINTER(ctypes.c_size_t),
        ]
        self.kernel32.ReadProcessMemory.restype = wintypes.BOOL

    @staticmethod
    def is_admin() -> bool:
        if os.name != "nt":
            return os.geteuid() == 0 if hasattr(os, "geteuid") else False
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False

    def iter_regions(self, pid: int, executable_only: bool = False):
        access = self.PROCESS_QUERY_INFORMATION | self.PROCESS_VM_READ
        handle = self.kernel32.OpenProcess(access, False, pid)
        if not handle:
            err = ctypes.get_last_error()
            raise PermissionError(f"OpenProcess({pid}) 失败，错误码 {err}")

        try:
            address = 0
            mbi = self.MEMORY_BASIC_INFORMATION()
            mbi_size = ctypes.sizeof(mbi)
            max_address = (1 << (ctypes.sizeof(ctypes.c_void_p) * 8)) - 1
            while address < max_address:
                result = self.kernel32.VirtualQueryEx(
                    handle, ctypes.c_void_p(address), ctypes.byref(mbi), mbi_size
                )
                if result == 0:
                    break

                base = int(mbi.BaseAddress or 0)
                size = int(mbi.RegionSize or 0)
                protect = int(mbi.Protect)
                readable = (
                    mbi.State == self.MEM_COMMIT
                    and not (protect & self.PAGE_GUARD)
                    and not (protect & self.PAGE_NOACCESS)
                )
                executable = bool(protect & 0xF0) and (protect & 0xF0) in self.EXECUTE_FLAGS
                if readable and size > 0 and (not executable_only or executable):
                    yield handle, base, size

                next_address = base + max(size, 0x1000)
                if next_address <= address:
                    break
                address = next_address
        finally:
            self.kernel32.CloseHandle(handle)

    def read_chunks(self, handle, base: int, region_size: int, chunk_size: int = DEFAULT_CHUNK_SIZE):
        offset = 0
        carry = b""
        carry_base = base
        while offset < region_size:
            to_read = min(chunk_size, region_size - offset)
            buffer = ctypes.create_string_buffer(to_read)
            bytes_read = ctypes.c_size_t(0)
            ok = self.kernel32.ReadProcessMemory(
                handle,
                ctypes.c_void_p(base + offset),
                buffer,
                to_read,
                ctypes.byref(bytes_read),
            )
            if ok and bytes_read.value:
                data = buffer.raw[: bytes_read.value]
                if carry:
                    data = carry + data
                    chunk_base = carry_base
                else:
                    chunk_base = base + offset
                yield chunk_base, data
                carry = data[-CHUNK_OVERLAP:] if len(data) > CHUNK_OVERLAP else data
                carry_base = chunk_base + len(data) - len(carry)
            offset += to_read


class YaraGuiScanner:
    def __init__(self, root: Tk) -> None:
        self.root = root
        self.root.title("YARA GUI Scanner")
        self.root.geometry("1280x760")
        self.root.minsize(1100, 650)

        self.rules = None
        self.rule_filepaths: dict[str, str] = {}
        self.rule_displays: list[RuleDisplay] = []
        self.rule_display_by_key: dict[tuple[str, str], str] = {}
        self.rule_source_by_key: dict[tuple[str, str], str] = {}
        self.file_targets: list[FileTarget] = []
        self.process_targets: list[ProcessTarget] = []
        self.process_item_by_pid: dict[int, str] = {}
        self.all_rows: list[ScanRow] = []
        self.pending_ui_rows: list[ScanRow] = []
        self.worker: threading.Thread | None = None
        self.events: queue.Queue[tuple[str, object]] = queue.Queue()
        self.stop_event = threading.Event()
        self.scan_started_at = 0.0
        self.scan_timeout_seconds = 60
        self.scan_file_workers = min(4, max(1, os.cpu_count() or 1))

        self.target_mode = StringVar(value="files")
        self.extension_filter = StringVar(value=".exe,.dll,.bin")
        self.max_file_mb = DoubleVar(value=100.0)
        self.file_worker_count = IntVar(value=min(4, max(1, os.cpu_count() or 1)))
        self.executable_memory_only = BooleanVar(value=False)
        self.timeout_seconds = IntVar(value=60)
        self.filter_field = StringVar(value="全部")
        self.filter_text = StringVar(value="")
        self.progress_value = DoubleVar(value=0.0)
        self.status_text = StringVar(value="就绪")

        self._build_menu()
        self._build_ui()
        self.root.after(100, self._poll_events)
        self._check_dependencies()

    def _build_menu(self) -> None:
        menubar = ttk.Frame(self.root)
        self.root.option_add("*tearOff", False)

        menu = __import__("tkinter").Menu(self.root)
        file_menu = __import__("tkinter").Menu(menu)
        file_menu.add_command(label="加载规则文件", command=self.load_rule_file)
        file_menu.add_command(label="加载规则目录", command=self.load_rule_directory)
        file_menu.add_separator()
        file_menu.add_command(label="导出结果 CSV", command=self.export_csv)
        file_menu.add_command(label="导出结果 Excel", command=self.export_excel)
        file_menu.add_separator()
        file_menu.add_command(label="退出", command=self.root.destroy)
        menu.add_cascade(label="文件", menu=file_menu)

        view_menu = __import__("tkinter").Menu(menu)
        view_menu.add_command(label="刷新进程列表", command=self.refresh_processes)
        view_menu.add_command(label="清空结果", command=self.clear_results)
        menu.add_cascade(label="查看", menu=view_menu)

        help_menu = __import__("tkinter").Menu(menu)
        help_menu.add_command(label="关于", command=self.show_about)
        menu.add_cascade(label="帮助", menu=help_menu)
        self.root.config(menu=menu)
        menubar.destroy()

    def _build_ui(self) -> None:
        root_pane = ttk.PanedWindow(self.root, orient=HORIZONTAL)
        root_pane.pack(fill=BOTH, expand=True, padx=8, pady=8)

        left = ttk.Frame(root_pane, width=350)
        right = ttk.Frame(root_pane)
        root_pane.add(left, weight=0)
        root_pane.add(right, weight=1)

        self._build_left_panel(left)
        self._build_right_panel(right)

        status = ttk.Frame(self.root)
        status.pack(fill="x", padx=8, pady=(0, 8))
        ttk.Label(status, textvariable=self.status_text, anchor=W).pack(side=LEFT, fill="x", expand=True)
        ttk.Label(status, text="耗时:").pack(side=LEFT, padx=(8, 2))
        self.elapsed_label = ttk.Label(status, text="0.0s")
        self.elapsed_label.pack(side=LEFT)

    def _build_left_panel(self, parent: ttk.Frame) -> None:
        rules_box = ttk.LabelFrame(parent, text="规则加载")
        rules_box.pack(fill="x", pady=(0, 8))
        buttons = ttk.Frame(rules_box)
        buttons.pack(fill="x", padx=8, pady=8)
        ttk.Button(buttons, text="加载规则文件", command=self.load_rule_file).pack(side=LEFT, fill="x", expand=True)
        ttk.Button(buttons, text="加载规则目录", command=self.load_rule_directory).pack(side=LEFT, fill="x", expand=True, padx=(6, 0))
        self.rule_count_label = ttk.Label(rules_box, text="已加载规则: 0")
        self.rule_count_label.pack(anchor=W, padx=8)
        self.rule_list = __import__("tkinter").Listbox(rules_box, height=8, exportselection=False)
        self.rule_list.pack(fill="both", padx=8, pady=8)

        target_box = ttk.LabelFrame(parent, text="扫描目标")
        target_box.pack(fill="both", expand=True, pady=(0, 8))
        mode_row = ttk.Frame(target_box)
        mode_row.pack(fill="x", padx=8, pady=8)
        ttk.Radiobutton(mode_row, text="文件/文件夹", variable=self.target_mode, value="files").pack(side=LEFT)
        ttk.Radiobutton(mode_row, text="进程内存", variable=self.target_mode, value="processes").pack(side=LEFT, padx=(12, 0))

        file_buttons = ttk.Frame(target_box)
        file_buttons.pack(fill="x", padx=8)
        ttk.Button(file_buttons, text="选择文件", command=self.select_files).pack(side=LEFT, fill="x", expand=True)
        ttk.Button(file_buttons, text="选择文件夹", command=self.select_folder).pack(side=LEFT, fill="x", expand=True, padx=(6, 0))
        ttk.Button(file_buttons, text="删除选中文件", command=self.remove_selected_files).pack(side=LEFT, fill="x", expand=True, padx=(6, 0))

        ttk.Label(target_box, text="文件目标").pack(anchor=W, padx=8, pady=(8, 0))
        self.file_list = __import__("tkinter").Listbox(target_box, height=7, exportselection=False, selectmode="extended")
        self.file_list.pack(fill="both", expand=True, padx=8, pady=(2, 8))

        process_buttons = ttk.Frame(target_box)
        process_buttons.pack(fill="x", padx=8)
        ttk.Button(process_buttons, text="刷新进程", command=self.refresh_processes).pack(side=LEFT, fill="x", expand=True)
        ttk.Button(process_buttons, text="添加选中进程", command=self.add_selected_processes).pack(side=LEFT, fill="x", expand=True, padx=(6, 0))
        ttk.Button(process_buttons, text="删除选中进程", command=self.remove_selected_processes).pack(side=LEFT, fill="x", expand=True, padx=(6, 0))

        columns = ("pid", "name")
        self.process_tree = ttk.Treeview(target_box, columns=columns, show="headings", height=7, selectmode="extended")
        self.process_tree.heading("pid", text="PID")
        self.process_tree.heading("name", text="进程名")
        self.process_tree.column("pid", width=70, anchor=W)
        self.process_tree.column("name", width=190, anchor=W)
        self.process_tree.pack(fill="both", expand=True, padx=8, pady=(8, 4))
        self.process_tree.bind("<Double-1>", lambda _event: self.add_selected_processes())
        self.selected_process_label = ttk.Label(target_box, text="已选进程: 0")
        self.selected_process_label.pack(anchor=W, padx=8, pady=(0, 8))
        self.selected_process_list = __import__("tkinter").Listbox(target_box, height=4, exportselection=False, selectmode="extended")
        self.selected_process_list.pack(fill="both", expand=False, padx=8, pady=(0, 8))

        option_box = ttk.LabelFrame(parent, text="扫描选项")
        option_box.pack(fill="x", pady=(0, 8))
        ttk.Label(option_box, text="扩展名过滤(逗号分隔，如 .exe,.dll；留空为全部)").pack(anchor=W, padx=8, pady=(8, 0))
        ttk.Entry(option_box, textvariable=self.extension_filter).pack(fill="x", padx=8, pady=(2, 6))
        size_row = ttk.Frame(option_box)
        size_row.pack(fill="x", padx=8, pady=4)
        ttk.Label(size_row, text="最大文件大小(MB)").pack(side=LEFT)
        ttk.Spinbox(size_row, textvariable=self.max_file_mb, from_=0, to=102400, increment=10, width=10).pack(side=RIGHT)
        timeout_row = ttk.Frame(option_box)
        timeout_row.pack(fill="x", padx=8, pady=4)
        ttk.Label(timeout_row, text="单次 YARA 超时(秒)").pack(side=LEFT)
        ttk.Spinbox(timeout_row, textvariable=self.timeout_seconds, from_=1, to=3600, increment=5, width=10).pack(side=RIGHT)
        worker_row = ttk.Frame(option_box)
        worker_row.pack(fill="x", padx=8, pady=4)
        ttk.Label(worker_row, text="文件扫描线程数").pack(side=LEFT)
        ttk.Spinbox(worker_row, textvariable=self.file_worker_count, from_=1, to=32, increment=1, width=10).pack(side=RIGHT)
        ttk.Checkbutton(option_box, text="内存扫描仅扫描可执行页", variable=self.executable_memory_only).pack(anchor=W, padx=8, pady=(4, 8))

        scan_box = ttk.Frame(parent)
        scan_box.pack(fill="x")
        ttk.Button(scan_box, text="开始扫描", command=self.start_scan).pack(fill="x")
        self.progress = ttk.Progressbar(scan_box, variable=self.progress_value, maximum=100)
        self.progress.pack(fill="x", pady=(8, 0))

    def _build_right_panel(self, parent: ttk.Frame) -> None:
        filter_row = ttk.Frame(parent)
        filter_row.pack(fill="x", pady=(0, 6))
        ttk.Label(filter_row, text="过滤").pack(side=LEFT)
        filter_fields = ("全部", "目标类型", "目标路径/进程", "规则文件", "匹配规则", "特征标识", "匹配特征")
        field_combo = ttk.Combobox(
            filter_row,
            textvariable=self.filter_field,
            values=filter_fields,
            state="readonly",
            width=14,
        )
        field_combo.pack(side=LEFT, padx=(6, 0))
        filter_entry = ttk.Entry(filter_row, textvariable=self.filter_text)
        filter_entry.pack(side=LEFT, fill="x", expand=True, padx=(6, 6))
        ttk.Button(filter_row, text="清空", command=lambda: self.filter_text.set("")).pack(side=RIGHT)
        ttk.Button(filter_row, text="清空结果", command=self.clear_results).pack(side=RIGHT, padx=(0, 6))
        ttk.Button(filter_row, text="导出 CSV", command=self.export_csv).pack(side=RIGHT, padx=(0, 6))
        ttk.Button(filter_row, text="导出 Excel", command=self.export_excel).pack(side=RIGHT, padx=(0, 6))
        self.filter_text.trace_add("write", lambda *_: self.refresh_results())
        self.filter_field.trace_add("write", lambda *_: self.refresh_results())

        columns = ("type", "target", "rule_source", "rule", "string", "data", "offset_type", "offset")
        self.results_tree = ttk.Treeview(parent, columns=columns, show="headings", selectmode="extended")
        headings = {
            "type": "目标类型",
            "target": "目标路径/进程",
            "rule_source": "规则文件",
            "rule": "匹配规则",
            "string": "特征标识",
            "data": "匹配特征",
            "offset_type": "位置类型",
            "offset": "偏移/地址",
        }
        widths = {
            "type": 80,
            "target": 260,
            "rule_source": 260,
            "rule": 220,
            "string": 110,
            "data": 280,
            "offset_type": 90,
            "offset": 130,
        }
        for col in columns:
            self.results_tree.heading(col, text=headings[col], command=lambda c=col: self.sort_results(c))
            self.results_tree.column(col, width=widths[col], anchor=W)
        yscroll = ttk.Scrollbar(parent, orient=VERTICAL, command=self.results_tree.yview)
        xscroll = ttk.Scrollbar(parent, orient=HORIZONTAL, command=self.results_tree.xview)
        self.results_tree.configure(yscrollcommand=yscroll.set, xscrollcommand=xscroll.set)
        self.results_tree.bind("<Control-c>", self.copy_selected_rows)
        self.results_tree.bind("<Control-C>", self.copy_selected_rows)
        self.results_tree.bind("<Button-3>", self.show_results_context_menu)
        self.results_tree.pack(side=LEFT, fill=BOTH, expand=True)
        yscroll.pack(side=RIGHT, fill="y")
        xscroll.pack(side="bottom", fill="x")

        log_box = ttk.LabelFrame(parent, text="日志")
        log_box.pack(fill="x", pady=(8, 0))
        self.log_text = __import__("tkinter").Text(log_box, height=9, wrap="word")
        self.log_text.pack(fill="both", expand=True, padx=6, pady=6)

        self.result_context_cell = ""
        self.result_context_menu = __import__("tkinter").Menu(self.root, tearoff=False)
        self.result_context_menu.add_command(label="复制单元格", command=self.copy_context_cell)
        self.result_context_menu.add_command(label="复制选中行", command=self.copy_selected_rows)
        self.result_context_menu.add_command(label="复制偏移/地址", command=self.copy_selected_offsets)

    def _check_dependencies(self) -> None:
        if yara is None:
            if YARA_IMPORT_ERROR is None:
                detail = "缺少 yara-python。请运行: python -m pip install yara-python"
            else:
                detail = f"yara-python 加载失败: {YARA_IMPORT_ERROR}"
            package_conflict = self._detect_yara_package_conflict()
            if package_conflict:
                detail = f"{detail}\n检测到包冲突: {package_conflict}"
            self.log(detail)
            self.log(YARA_DLL_HINT.replace("\n", " "))
            messagebox.showwarning("YARA 依赖不可用", f"{detail}\n\n{YARA_DLL_HINT}")
        if psutil is None:
            self.log("缺少 psutil。进程枚举功能受限。建议运行: python -m pip install psutil")
        self.refresh_processes()

    @staticmethod
    def _detect_yara_package_conflict() -> str:
        try:
            wrong_yara_version = importlib.metadata.version("yara")
        except importlib.metadata.PackageNotFoundError:
            wrong_yara_version = ""
        try:
            yara_python_version = importlib.metadata.version("yara-python")
        except importlib.metadata.PackageNotFoundError:
            yara_python_version = ""

        if wrong_yara_version and yara_python_version:
            return (
                f"同时安装了 yara {wrong_yara_version} 和 yara-python {yara_python_version}。"
                "请卸载 yara，只保留 yara-python。"
            )
        if wrong_yara_version and not yara_python_version:
            return f"安装的是 yara {wrong_yara_version}，请改装 yara-python。"
        return ""

    def load_rule_file(self) -> None:
        path = filedialog.askopenfilename(
            title="选择 YARA 规则文件",
            filetypes=[("YARA rules", "*.yar *.yara"), ("All files", "*.*")],
        )
        if path:
            self._compile_rules([Path(path)])

    def load_rule_directory(self) -> None:
        folder = filedialog.askdirectory(title="选择 YARA 规则目录")
        if not folder:
            return
        paths = sorted(p for p in Path(folder).rglob("*") if p.is_file() and p.suffix.lower() in RULE_EXTENSIONS)
        self._compile_rules(paths)

    def _compile_rules(self, paths: list[Path]) -> None:
        if yara is None:
            detail = f"\n\n原始错误: {YARA_IMPORT_ERROR}" if YARA_IMPORT_ERROR else ""
            messagebox.showerror("YARA 依赖不可用", f"无法加载 yara-python，不能编译规则。{detail}\n\n{YARA_DLL_HINT}")
            return
        if not paths:
            messagebox.showinfo("没有规则", "未找到 .yar 或 .yara 文件。")
            return

        self.log(f"开始编译 {len(paths)} 个规则文件...")
        filepaths = {f"ns_{idx}": str(path) for idx, path in enumerate(paths)}
        try:
            sources = {
                namespace: Path(path).read_text(encoding="utf-8", errors="ignore")
                for namespace, path in filepaths.items()
            }
            compiled = yara.compile(
                sources=sources,
                include_callback=self._include_callback(filepaths),
            )
        except Exception as exc:
            self.log(f"规则编译失败: {exc}")
            messagebox.showerror("规则编译失败", str(exc))
            return

        self.rules = compiled
        self.rule_filepaths = filepaths
        self.rule_displays = self._parse_rule_displays(filepaths)
        self.rule_display_by_key = {
            (item.namespace, item.rule): item.display_name for item in self.rule_displays
        }
        self.rule_source_by_key = {
            (item.namespace, item.rule): item.source for item in self.rule_displays
        }
        self.rule_list.delete(0, END)
        for item in self.rule_displays:
            self.rule_list.insert(END, item.display_name)
        self.rule_count_label.config(text=f"已加载规则: {len(self.rule_displays)}")
        warnings = getattr(compiled, "warnings", None)
        if warnings:
            self.log("规则编译警告: " + "; ".join(str(w) for w in warnings))
        self.log(f"规则编译完成，解析到 {len(self.rule_displays)} 条规则。")

    @staticmethod
    def _include_callback(filepaths: dict[str, str]):
        def callback(requested_filename: str, filename: str | None, namespace: str) -> str:
            search_dirs: list[Path] = []
            if namespace in filepaths:
                search_dirs.append(Path(filepaths[namespace]).parent)
            if filename:
                search_dirs.append(Path(filename).parent)
            search_dirs.append(Path.cwd())

            requested = Path(requested_filename)
            candidates = [requested] if requested.is_absolute() else []
            candidates.extend(base / requested for base in search_dirs)
            for candidate in candidates:
                if candidate.exists():
                    return candidate.read_text(encoding="utf-8", errors="ignore")
            raise FileNotFoundError(f"include 文件未找到: {requested_filename}")

        return callback

    def _parse_rule_displays(self, filepaths: dict[str, str]) -> list[RuleDisplay]:
        displays: list[RuleDisplay] = []
        for namespace, path in filepaths.items():
            try:
                text = Path(path).read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            for rule_name, body in self._iter_rule_blocks(text):
                display = rule_name
                displays.append(
                    RuleDisplay(
                        namespace,
                        rule_name,
                        path,
                        display,
                    )
                )
        return displays

    @staticmethod
    def _iter_rule_blocks(text: str):
        rule_re = re.compile(r"\brule\s+([A-Za-z_][A-Za-z0-9_]*)\b[^{]*\{", re.MULTILINE)
        for match in rule_re.finditer(text):
            start = match.end()
            depth = 1
            idx = start
            in_string = False
            escaped = False
            while idx < len(text):
                ch = text[idx]
                if in_string:
                    if escaped:
                        escaped = False
                    elif ch == "\\":
                        escaped = True
                    elif ch == '"':
                        in_string = False
                else:
                    if ch == '"':
                        in_string = True
                    elif ch == "{":
                        depth += 1
                    elif ch == "}":
                        depth -= 1
                        if depth == 0:
                            yield match.group(1), text[start:idx]
                            break
                idx += 1

    @staticmethod
    def _parse_meta(body: str) -> dict[str, str]:
        meta_match = re.search(r"\bmeta\s*:\s*(.*?)(?:\n\s*(?:strings|condition)\s*:)", body, re.DOTALL | re.IGNORECASE)
        if not meta_match:
            return {}
        meta: dict[str, str] = {}
        for line in meta_match.group(1).splitlines():
            item = re.match(r"\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+?)\s*$", line)
            if not item:
                continue
            value = item.group(2).strip().rstrip(",")
            if value.startswith('"') and value.endswith('"'):
                value = value[1:-1]
            meta[item.group(1)] = value
        return meta

    def select_files(self) -> None:
        paths = filedialog.askopenfilenames(title="选择待扫描文件")
        if paths:
            self.target_mode.set("files")
            for path in paths:
                self._add_file_target(path)

    def select_folder(self) -> None:
        folder = filedialog.askdirectory(title="选择待扫描文件夹")
        if not folder:
            return
        self.target_mode.set("files")
        for root, _, files in os.walk(folder):
            for name in files:
                self._add_file_target(str(Path(root) / name))
        self.log(f"已添加文件夹目标: {folder}")

    def _add_file_target(self, path: str) -> None:
        normalized = str(Path(path))
        if not any(t.path == normalized for t in self.file_targets):
            self.file_targets.append(FileTarget(normalized))
            self.file_list.insert(END, normalized)

    def remove_selected_files(self) -> None:
        selected = list(self.file_list.curselection())
        if not selected:
            self.log("没有删除文件：请先在文件目标列表中选择一个或多个文件。")
            return
        for index in sorted(selected, reverse=True):
            self.file_list.delete(index)
            del self.file_targets[index]
        self.log(f"已删除 {len(selected)} 个文件扫描目标。")

    def refresh_processes(self) -> None:
        self.process_item_by_pid.clear()
        for item in self.process_tree.get_children():
            self.process_tree.delete(item)
        if psutil is None:
            return
        processes = []
        for proc in psutil.process_iter(["pid", "name"]):
            try:
                info = proc.info
                processes.append((int(info["pid"]), info.get("name") or ""))
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        for pid, name in sorted(processes, key=lambda item: (item[1].lower(), item[0])):
            item_id = self.process_tree.insert("", END, values=(pid, name))
            self.process_item_by_pid[pid] = item_id
        self.log(f"进程列表已刷新: {len(processes)} 个进程。")

    def add_selected_processes(self) -> None:
        self.target_mode.set("processes")
        added = 0
        selected_items = list(self.process_tree.selection())
        focus_item = self.process_tree.focus()
        if not selected_items and focus_item:
            selected_items = [focus_item]

        for item in selected_items:
            values = self.process_tree.item(item, "values")
            if len(values) < 2:
                continue
            pid_text, name = values[:2]
            pid = int(pid_text)
            if not any(target.pid == pid for target in self.process_targets):
                self.process_targets.append(ProcessTarget(pid, name))
                self.selected_process_list.insert(END, f"{name} ({pid})")
                added += 1
        self.selected_process_label.config(text=f"已选进程: {len(self.process_targets)}")
        if added:
            self.log(f"已添加 {added} 个进程目标。")
        else:
            self.log("没有添加进程：请先在进程列表中单击选中一个或多个进程。")

    def remove_selected_processes(self) -> None:
        selected = list(self.selected_process_list.curselection())
        if not selected:
            self.log("没有删除进程：请先在已选进程列表中选择一个或多个进程。")
            return
        for index in sorted(selected, reverse=True):
            self.selected_process_list.delete(index)
            del self.process_targets[index]
        self.selected_process_label.config(text=f"已选进程: {len(self.process_targets)}")
        self.log(f"已删除 {len(selected)} 个进程扫描目标。")

    def start_scan(self) -> None:
        if self.worker and self.worker.is_alive():
            messagebox.showinfo("扫描中", "当前已有扫描任务在运行。")
            return
        if self.rules is None:
            messagebox.showwarning("未加载规则", "请先加载并编译 YARA 规则。")
            return

        if self.target_mode.get() == "files":
            targets = self._filtered_file_targets()
        else:
            targets = list(self.process_targets)
            if not WindowsMemoryReader.is_admin():
                self.log("提示: 当前不是管理员权限，部分进程内存可能无法读取。")
                messagebox.showwarning("权限提示", "内存扫描可能需要管理员权限。\n若大量进程失败，请以管理员身份运行。")

        if not targets:
            messagebox.showwarning("未选择目标", "请添加至少一个扫描目标。")
            return

        self.stop_event.clear()
        self.progress_value.set(0)
        self.scan_timeout_seconds = int(self.timeout_seconds.get())
        self.scan_file_workers = int(self.file_worker_count.get())
        self.scan_started_at = time.monotonic()
        self.status_text.set("扫描中...")
        self.worker = threading.Thread(target=self._scan_worker, args=(self.target_mode.get(), targets), daemon=True)
        self.worker.start()
        self.log(f"开始扫描 {len(targets)} 个目标。")

    def _filtered_file_targets(self) -> list[FileTarget]:
        exts = {
            ext.strip().lower() if ext.strip().startswith(".") else f".{ext.strip().lower()}"
            for ext in self.extension_filter.get().split(",")
            if ext.strip()
        }
        max_bytes = int(max(self.max_file_mb.get(), 0) * 1024 * 1024)
        targets = []
        for target in self.file_targets:
            path = Path(target.path)
            try:
                if exts and path.suffix.lower() not in exts:
                    continue
                if max_bytes > 0 and path.stat().st_size > max_bytes:
                    self.events.put(("log", f"跳过超大文件: {path}"))
                    continue
                targets.append(target)
            except OSError as exc:
                self.events.put(("log", f"跳过文件 {path}: {exc}"))
        return targets

    def _scan_worker(self, mode: str, targets: list[FileTarget | ProcessTarget]) -> None:
        total = len(targets)
        try:
            if mode == "files":
                self._scan_files_parallel(targets)  # type: ignore[arg-type]
                self.events.put(("done", None))
                return

            for index, target in enumerate(targets, start=1):
                if self.stop_event.is_set():
                    break
                try:
                    self._scan_process(target)  # type: ignore[arg-type]
                except Exception as exc:
                    self.events.put(("log", f"扫描失败: {target} -> {exc}"))
                self.events.put(("progress", index / total * 100))
            self.events.put(("done", None))
        except Exception:
            self.events.put(("log", traceback.format_exc()))
            self.events.put(("done", None))

    def _scan_files_parallel(self, targets: list[FileTarget]) -> None:
        total = len(targets)
        completed = 0
        workers = min(max(1, self.scan_file_workers), total)
        self.events.put(("log", f"文件扫描并发线程数: {workers}"))
        with ThreadPoolExecutor(max_workers=workers) as executor:
            future_map = {executor.submit(self._scan_file_rows, target): target for target in targets}
            for future in as_completed(future_map):
                if self.stop_event.is_set():
                    break
                target = future_map[future]
                try:
                    rows = future.result()
                    if rows:
                        self.events.put(("rows", rows))
                except Exception as exc:
                    self.events.put(("log", f"扫描失败: {target.path} -> {exc}"))
                completed += 1
                self.events.put(("progress", completed / total * 100))
                if completed == total or completed % 50 == 0:
                    self.events.put(("log", f"文件扫描进度: {completed}/{total}"))

    def _scan_file_rows(self, target: FileTarget) -> list[ScanRow]:
        data = Path(target.path).read_bytes()
        matches = self.rules.match(data=data, timeout=self.scan_timeout_seconds)
        return list(self._rows_from_matches("文件", target.path, matches, base_offset=0))

    def _scan_process(self, target: ProcessTarget) -> None:
        self.events.put(("log", f"扫描进程: {target.name} ({target.pid})"))
        reader = WindowsMemoryReader()
        target_label = f"{target.name} ({target.pid})"
        region_count = 0
        for handle, base, region_size in reader.iter_regions(target.pid, self.executable_memory_only.get()):
            region_count += 1
            for chunk_base, data in reader.read_chunks(handle, base, region_size):
                try:
                    matches = self.rules.match(data=data, timeout=self.scan_timeout_seconds)
                except Exception as exc:
                    self.events.put(("log", f"进程 {target.pid} 区域 0x{chunk_base:X} 扫描失败: {exc}"))
                    continue
                for row in self._rows_from_matches("进程", target_label, matches, base_offset=chunk_base):
                    self.events.put(("row", row))
        self.events.put(("log", f"进程扫描完成: {target_label}, 可读区域 {region_count} 个。"))

    def _rows_from_matches(self, target_type: str, target: str, matches, base_offset: int):
        for match in matches:
            display_rule = self.rule_display_by_key.get((match.namespace, match.rule))
            if not display_rule:
                display_rule = match.rule
            rule_source = self.rule_source_by_key.get(
                (match.namespace, match.rule),
                self.rule_filepaths.get(match.namespace, ""),
            )
            offset_type = "内存地址" if target_type == "进程" else "文件偏移"
            emitted = False
            for string_match in getattr(match, "strings", []) or []:
                identifier = getattr(string_match, "identifier", "")
                instances = getattr(string_match, "instances", None)
                if instances is None:
                    try:
                        offset, identifier, data = string_match
                        yield ScanRow(
                            target_type,
                            target,
                            rule_source,
                            display_rule,
                            str(identifier),
                            self._format_data(data),
                            offset_type,
                            self._format_offset(base_offset + int(offset), target_type),
                        )
                        emitted = True
                    except Exception:
                        continue
                else:
                    for instance in instances:
                        offset = base_offset + int(getattr(instance, "offset", 0))
                        data = getattr(instance, "matched_data", b"")
                        yield ScanRow(
                            target_type,
                            target,
                            rule_source,
                            display_rule,
                            identifier,
                            self._format_data(data),
                            offset_type,
                            self._format_offset(offset, target_type),
                        )
                        emitted = True
            if not emitted:
                yield ScanRow(target_type, target, rule_source, display_rule, "(rule matched)", "", offset_type, "")

    @staticmethod
    def _format_data(data) -> str:
        if data is None:
            return ""
        if isinstance(data, str):
            raw = data.encode("utf-8", errors="replace")
        else:
            raw = bytes(data)
        preview = raw[:64]
        ascii_preview = "".join(chr(b) if 32 <= b < 127 else "." for b in preview)
        hex_preview = preview.hex(" ")
        suffix = " ..." if len(raw) > len(preview) else ""
        return f"{hex_preview} | {ascii_preview}{suffix}"

    @staticmethod
    def _format_offset(offset: int, target_type: str) -> str:
        return f"0x{offset:X}"

    def _poll_events(self) -> None:
        try:
            processed = 0
            while processed < UI_EVENT_BUDGET:
                kind, payload = self.events.get_nowait()
                processed += 1
                if kind == "log":
                    self.log(str(payload))
                elif kind == "row":
                    self.all_rows.append(payload)  # type: ignore[arg-type]
                    self.pending_ui_rows.append(payload)  # type: ignore[arg-type]
                elif kind == "rows":
                    rows = payload  # type: ignore[assignment]
                    self.all_rows.extend(rows)  # type: ignore[arg-type]
                    self.pending_ui_rows.extend(rows)  # type: ignore[arg-type]
                elif kind == "progress":
                    self.progress_value.set(float(payload))
                elif kind == "done":
                    elapsed = time.monotonic() - self.scan_started_at
                    self.status_text.set(f"扫描完成，命中 {len(self.all_rows)} 条")
                    self.elapsed_label.config(text=f"{elapsed:.1f}s")
                    self.log(f"扫描完成，耗时 {elapsed:.1f}s，结果 {len(self.all_rows)} 条。")
        except queue.Empty:
            pass
        self._flush_pending_rows()
        if self.worker and self.worker.is_alive() and self.scan_started_at:
            elapsed = time.monotonic() - self.scan_started_at
            self.elapsed_label.config(text=f"{elapsed:.1f}s")
        delay = 25 if self.pending_ui_rows else 100
        self.root.after(delay, self._poll_events)

    def _flush_pending_rows(self) -> None:
        if not self.pending_ui_rows:
            return
        batch = self.pending_ui_rows[:UI_ROW_INSERT_BUDGET]
        del self.pending_ui_rows[:UI_ROW_INSERT_BUDGET]
        for row in batch:
            self._insert_row(row)

    def _insert_row(self, row: ScanRow) -> None:
        needle = self.filter_text.get().strip().lower()
        values = self._result_values(row)
        if needle and not self._row_matches_filter(row, needle):
            return
        self.results_tree.insert("", END, values=values)

    @staticmethod
    def _result_values(row: ScanRow) -> tuple[str, str, str, str, str, str, str, str]:
        return (
            row.target_type,
            row.target,
            row.rule_source,
            row.rule,
            row.string_id,
            row.matched_data,
            row.offset_type,
            row.offset,
        )

    def _row_matches_filter(self, row: ScanRow, needle: str) -> bool:
        field = self.filter_field.get()
        field_values = {
            "目标类型": (row.target_type,),
            "目标路径/进程": (row.target,),
            "规则文件": (row.rule_source,),
            "匹配规则": (row.rule,),
            "特征标识": (row.string_id,),
            "匹配特征": (row.matched_data,),
        }
        values = field_values.get(
            field,
            (row.target_type, row.target, row.rule_source, row.rule, row.string_id, row.matched_data),
        )
        return any(needle in str(value).lower() for value in values)

    def refresh_results(self) -> None:
        for item in self.results_tree.get_children():
            self.results_tree.delete(item)
        for row in self.all_rows:
            self._insert_row(row)

    def sort_results(self, column: str) -> None:
        rows = [(self.results_tree.set(item, column), item) for item in self.results_tree.get_children("")]
        rows.sort(key=lambda item: item[0].lower())
        for index, (_, item) in enumerate(rows):
            self.results_tree.move(item, "", index)

    def show_results_context_menu(self, event) -> None:
        row_id = self.results_tree.identify_row(event.y)
        column_id = self.results_tree.identify_column(event.x)
        self.result_context_cell = ""
        if row_id:
            if row_id not in self.results_tree.selection():
                self.results_tree.selection_set(row_id)
            column_index = int(column_id.lstrip("#") or "0") - 1
            values = self.results_tree.item(row_id, "values")
            if 0 <= column_index < len(values):
                self.result_context_cell = str(values[column_index])
        self.result_context_menu.tk_popup(event.x_root, event.y_root)

    def copy_context_cell(self) -> None:
        if self.result_context_cell:
            self._copy_text_to_clipboard(self.result_context_cell)

    def copy_selected_rows(self, event=None) -> str:
        selected = self.results_tree.selection()
        if not selected:
            return "break"
        lines = ["\t".join(self._export_headers())]
        for item in selected:
            values = [str(value) for value in self.results_tree.item(item, "values")]
            lines.append("\t".join(values))
        self._copy_text_to_clipboard("\n".join(lines))
        return "break"

    def copy_selected_offsets(self) -> None:
        selected = self.results_tree.selection()
        if not selected:
            return
        offsets = []
        for item in selected:
            values = self.results_tree.item(item, "values")
            if len(values) >= 8:
                offsets.append(str(values[7]))
        self._copy_text_to_clipboard("\n".join(offsets))

    def _copy_text_to_clipboard(self, text: str) -> None:
        self.root.clipboard_clear()
        self.root.clipboard_append(text)
        self.root.update_idletasks()
        self.log("已复制到剪贴板。")

    def clear_results(self) -> None:
        self.all_rows.clear()
        self.pending_ui_rows.clear()
        for item in self.results_tree.get_children():
            self.results_tree.delete(item)
        self.progress_value.set(0)
        self.status_text.set("就绪")
        self.elapsed_label.config(text="0.0s")
        self.log("结果已清空。")

    def export_csv(self) -> None:
        if not self.all_rows:
            messagebox.showinfo("没有结果", "当前没有可导出的扫描结果。")
            return
        path = filedialog.asksaveasfilename(
            title="导出 CSV",
            defaultextension=".csv",
            filetypes=[("CSV files", "*.csv"), ("All files", "*.*")],
        )
        if not path:
            return
        with open(path, "w", newline="", encoding="utf-8-sig") as fh:
            writer = csv.writer(fh)
            writer.writerow(self._export_headers())
            writer.writerows(self._export_rows())
        self.log(f"结果已导出: {path}")

    def export_excel(self) -> None:
        if not self.all_rows:
            messagebox.showinfo("没有结果", "当前没有可导出的扫描结果。")
            return
        path = filedialog.asksaveasfilename(
            title="导出 Excel",
            defaultextension=".xlsx",
            filetypes=[("Excel files", "*.xlsx"), ("All files", "*.*")],
        )
        if not path:
            return
        self._write_xlsx(path, [self._export_headers(), *self._export_rows()])
        self.log(f"Excel 结果已导出: {path}")

    @staticmethod
    def _export_headers() -> list[str]:
        return ["目标类型", "目标路径/进程", "规则文件", "匹配规则", "特征标识", "匹配特征", "位置类型", "偏移/地址"]

    def _export_rows(self) -> list[list[str]]:
        return [
            [
                row.target_type,
                row.target,
                row.rule_source,
                row.rule,
                row.string_id,
                row.matched_data,
                row.offset_type,
                row.offset,
            ]
            for row in self.all_rows
        ]

    @staticmethod
    def _write_xlsx(path: str, rows: list[list[str]]) -> None:
        def col_name(index: int) -> str:
            name = ""
            while index:
                index, remainder = divmod(index - 1, 26)
                name = chr(65 + remainder) + name
            return name

        sheet_rows = []
        for row_index, row in enumerate(rows, start=1):
            cells = []
            for col_index, value in enumerate(row, start=1):
                cell_ref = f"{col_name(col_index)}{row_index}"
                text = xml_escape(str(value))
                cells.append(f'<c r="{cell_ref}" t="inlineStr"><is><t>{text}</t></is></c>')
            sheet_rows.append(f'<row r="{row_index}">{"".join(cells)}</row>')

        worksheet = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
            '<sheetData>'
            + "".join(sheet_rows)
            + "</sheetData></worksheet>"
        )
        workbook = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
            'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
            '<sheets><sheet name="YARA Results" sheetId="1" r:id="rId1"/></sheets></workbook>'
        )
        content_types = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
            '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
            '<Default Extension="xml" ContentType="application/xml"/>'
            '<Override PartName="/xl/workbook.xml" '
            'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
            '<Override PartName="/xl/worksheets/sheet1.xml" '
            'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
            "</Types>"
        )
        root_rels = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" '
            'Target="xl/workbook.xml"/></Relationships>'
        )
        workbook_rels = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" '
            'Target="worksheets/sheet1.xml"/></Relationships>'
        )

        with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("[Content_Types].xml", content_types)
            archive.writestr("_rels/.rels", root_rels)
            archive.writestr("xl/workbook.xml", workbook)
            archive.writestr("xl/_rels/workbook.xml.rels", workbook_rels)
            archive.writestr("xl/worksheets/sheet1.xml", worksheet)

    def log(self, message: str) -> None:
        timestamp = time.strftime("%H:%M:%S")
        self.log_text.insert(END, f"[{timestamp}] {message}\n")
        self.log_text.see(END)

    def show_about(self) -> None:
        messagebox.showinfo(
            "关于",
            "YARA GUI Scanner\n"
            "支持规则目录/文件加载、文件扫描、Windows 进程内存扫描和 CSV 导出。\n"
            "依赖: yara-python, psutil",
        )


def main() -> int:
    root = Tk()
    style = ttk.Style(root)
    if "vista" in style.theme_names():
        style.theme_use("vista")
    YaraGuiScanner(root)
    root.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
