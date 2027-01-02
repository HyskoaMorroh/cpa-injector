#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
CPA 配置生成器（图形界面）

给不想碰 YAML 的人用的前端：填表格 -> 点生成 -> 出配置文件。
复用 cpa_account_injector.py 的全部逻辑，不重写核心。
"""
import os
import re
import sys
import io
import queue
import threading
import contextlib
import copy
import csv
import hashlib
import shutil
import zlib
import traceback
import tempfile
import subprocess
import time
import json
import tkinter as tk
from tkinter import ttk, messagebox, filedialog, simpledialog
import yaml
from pathlib import Path

import checkin_bridge


def _load_core():
    """加载核心模块。开发时同目录 import；打包成 exe 后 PyInstaller 已收集为顶层模块。"""
    try:
        import cpa_account_injector as c
        return c
    except ImportError:
        import importlib.util
        here = (os.path.dirname(sys.executable) if getattr(sys, "frozen", False)
                else os.path.dirname(os.path.abspath(__file__)))
        path = os.path.join(here, "cpa_account_injector.py")
        spec = importlib.util.spec_from_file_location("cpa_core", path)
        mod = importlib.util.module_from_spec(spec)
        sys.modules["cpa_core"] = mod
        spec.loader.exec_module(mod)
        return mod


core = _load_core()


def _load_probe():
    """
    加载 probe.py。拿不到就返回 None —— 界面要照常可用，
    只是「线上检测」那一块显示为不可用，不能因此崩掉整个程序。
    """
    try:
        import probe as p  # noqa: PLC0415
        return p
    except ImportError:
        pass
    try:
        import importlib.util  # noqa: PLC0415
        base = (os.path.dirname(sys.executable)
                if getattr(sys, "frozen", False)
                else os.path.dirname(os.path.abspath(__file__)))
        path = os.path.join(base, "probe.py")
        if not os.path.isfile(path):
            return None
        spec = importlib.util.spec_from_file_location("cpa_probe", path)
        if spec is None or spec.loader is None:
            return None
        mod = importlib.util.module_from_spec(spec)
        sys.modules["cpa_probe"] = mod
        spec.loader.exec_module(mod)
        return mod
    except Exception:  # noqa: BLE001
        return None


probe = _load_probe()


def _load_vendor_facts():
    """
    把官方厂商源的解析结果灌进 core，让模型库能标注型号来源与档位。

    用缓存优先、不主动联网 —— 界面启动不该为了标注去等网络。
    缓存不存在时抓一次（有超时），失败就静默跳过：
    标注缺失只是少了提示，不影响任何功能。
    """
    try:
        import contracts as C  # noqa: PLC0415
    except ImportError:
        try:
            import importlib.util  # noqa: PLC0415
            base = (os.path.dirname(sys.executable)
                    if getattr(sys, "frozen", False)
                    else os.path.dirname(os.path.abspath(__file__)))
            path = os.path.join(base, "contracts.py")
            if not os.path.isfile(path):
                return
            spec = importlib.util.spec_from_file_location("cpa_contracts", path)
            if spec is None or spec.loader is None:
                return
            C = importlib.util.module_from_spec(spec)
            sys.modules["cpa_contracts"] = C
            spec.loader.exec_module(C)
        except Exception:  # noqa: BLE001
            return
    try:
        cache = os.path.join(core.program_dir(), "vendor-cache.json")
        files, _notes = C.fetch_vendor_sources(cache_path=cache)
        core.apply_vendor_sources(C.parse_vendor_sources(files))
    except Exception:  # noqa: BLE001
        pass

# 永久禁探的站。真正的拒绝在 probe.py 的代码层（probe_allowed），
# 这里只为界面能提前置灰并说明原因。probe 模块缺失时退回内置副本，
# 保证界面仍能标记永久禁探的站点。
PROBE_DENY = probe.PROBE_DENY if probe is not None else frozenset({"facai.cloudns.org", "jianzhile.vip", "motomoto.lol"})

# 自定义禁探名单里有认不出的条目时，每个站的检测开关旁边显示的原因。
DENY_UNKNOWN_REASON = "禁探名单里有认不出的条目，改写之前不发任何检测请求（点「管理黑名单…」改写）"


def split_deny_entries(entries):
    """把声明文件里的自定义禁探名单分成 (认得出的主机, 认不出的原文)。

    认得出 = probe.py 能把它归一成一个主机（probe.normalize_host），检测时它就是按这个
    结果比对的。认不出的（写了 * 通配符、中间有空格……）probe.py 会直接丢掉，等于那一行
    没写；生成器的办法是名单里只要有这种条目就整次不检测。界面不能替使用者把它扔了：
    分出来单独显示、标明要改写，在使用者亲手改掉或删掉之前，它一直留在文件里。
    空白项不算条目（生成器也跳过）。
    """
    known, unknown = [], []
    for item in entries or ():
        text = str(item).strip()
        if not text:
            continue
        host = (probe.normalize_host(text) if probe is not None
                else text.lower().split("://")[-1].split("/")[0])
        if host:
            if host not in known:
                known.append(host)
        elif text not in unknown:
            unknown.append(text)
    return known, unknown

APP_TITLE = "CPA 配置生成器"
FONT = ("Microsoft YaHei UI", 10)
FONT_BOLD = ("Microsoft YaHei UI", 10, "bold")
FONT_SMALL = ("Microsoft YaHei UI", 9)
FONT_TITLE = ("Microsoft YaHei UI", 12, "bold")
FONT_MONO = ("Consolas", 9)

# ---------------------------------------------------------------------------
# 配色与样式
# ---------------------------------------------------------------------------
# 默认的 vista 主题几乎不给自定义空间（实测 Treeview 可配项为空），
# 所以切到 clam —— 它能配边框色、斑马纹、表头配色、选中高亮。
# 配色取「低饱和蓝灰」，长时间看不累；正文用近黑而非纯黑，减少眩光。
C_BG = "#f5f7fa"          # 窗口底
C_CARD = "#ffffff"        # 卡片/输入框底
C_LINE = "#c8d2e0"        # 边框线
C_LINE_SOFT = "#e3e9f2"   # 浅分隔线
C_TEXT = "#1f2937"        # 正文
C_MUTED = "#6b7280"       # 次要文字
C_ACCENT = "#2563eb"      # 主色（按钮、选中）
C_ACCENT_DARK = "#1d4ed8"
C_HEAD = "#e8eef8"        # 表头底
C_ROW_ALT = "#fafbfd"     # 斑马纹
C_OK = "#15803d"          # 正常
C_WARN = "#b45309"        # 警告
C_ERR = "#b91c1c"         # 错误


def init_style(root):
    """初始化全局样式。必须在创建控件前调用。"""
    style = ttk.Style(root)
    # 用 alt 而非 clam：两者都支持 Treeview 表头配色与边框，但 clam 的
    # 复选框勾选标记是**用字体符号画的** —— 我们把全局字体设成
    # Microsoft YaHei UI 后，该字体缺这个符号，勾选框会渲染成一个叉。
    # alt 的 indicator 是几何绘制（indicatorcolor），不依赖字体。
    try:
        style.theme_use("alt")
    except tk.TclError:
        pass

    root.configure(background=C_BG)

    # 基础控件
    style.configure(".", font=FONT, background=C_BG, foreground=C_TEXT)
    style.configure("TFrame", background=C_BG)
    style.configure("Card.TFrame", background=C_CARD, relief="solid", borderwidth=1)
    style.configure("TLabel", background=C_BG, foreground=C_TEXT)
    style.configure("Card.TLabel", background=C_CARD, foreground=C_TEXT)
    style.configure("Muted.TLabel", background=C_BG, foreground=C_MUTED, font=FONT_SMALL)
    style.configure("CardMuted.TLabel", background=C_CARD, foreground=C_MUTED, font=FONT_SMALL)
    style.configure("Title.TLabel", background=C_BG, foreground=C_TEXT, font=FONT_TITLE)
    style.configure("Section.TLabel", background=C_BG, foreground=C_ACCENT,
                    font=FONT_BOLD)

    # 输入框：白底 + 可见边框
    style.configure("TEntry", fieldbackground=C_CARD, foreground=C_TEXT,
                    bordercolor=C_LINE, lightcolor=C_LINE, darkcolor=C_LINE,
                    insertcolor=C_TEXT, padding=4)
    style.map("TEntry",
              bordercolor=[("focus", C_ACCENT)],
              lightcolor=[("focus", C_ACCENT)],
              darkcolor=[("focus", C_ACCENT)])

    # 下拉框
    style.configure("TCombobox", fieldbackground=C_CARD, background=C_CARD,
                    foreground=C_TEXT, bordercolor=C_LINE, arrowcolor=C_ACCENT,
                    lightcolor=C_LINE, darkcolor=C_LINE, padding=4)
    style.map("TCombobox",
              fieldbackground=[("readonly", C_CARD)],
              bordercolor=[("focus", C_ACCENT)],
              arrowcolor=[("active", C_ACCENT_DARK)])

    # 按钮：主次两级
    style.configure("TButton", background="#eef2f8", foreground=C_TEXT,
                    bordercolor=C_LINE, lightcolor="#eef2f8", darkcolor=C_LINE,
                    focuscolor=C_ACCENT, padding=(10, 5), relief="flat")
    style.map("TButton",
              background=[("active", "#e2e9f5"), ("pressed", "#d6e0f0")],
              bordercolor=[("active", C_ACCENT)],
              lightcolor=[("active", "#e2e9f5")])
    style.configure("Accent.TButton", background=C_ACCENT, foreground="#ffffff",
                    bordercolor=C_ACCENT_DARK, lightcolor=C_ACCENT,
                    darkcolor=C_ACCENT_DARK, padding=(14, 6), relief="flat")
    style.map("Accent.TButton",
              background=[("active", C_ACCENT_DARK), ("pressed", "#1e40af")],
              foreground=[("disabled", "#dbeafe")])
    style.configure("Danger.TButton", background="#fdf0f0", foreground=C_ERR,
                    bordercolor="#e8c4c4", lightcolor="#fdf0f0", darkcolor="#e8c4c4",
                    padding=(10, 5), relief="flat")
    style.map("Danger.TButton", background=[("active", "#f8dede")])

    # 页签：选中态用主色下划线 + 加粗
    style.configure("TNotebook", background=C_BG, bordercolor=C_LINE, tabmargins=(2, 6, 2, 0))
    style.configure("TNotebook.Tab", background="#e9edf4", foreground=C_MUTED,
                    padding=(20, 9), bordercolor=C_LINE, font=FONT)
    style.map("TNotebook.Tab",
              background=[("selected", C_CARD)],
              foreground=[("selected", C_ACCENT)],
              font=[("selected", FONT_BOLD)],
              expand=[("selected", (0, 0, 0, 2))])

    # 分组框（LabelFrame）：细边框 + 标题用主色
    style.configure("TLabelframe", background=C_BG, bordercolor=C_LINE,
                    lightcolor=C_BG, darkcolor=C_BG, relief="solid", borderwidth=1)
    style.configure("TLabelframe.Label", background=C_BG, foreground=C_ACCENT,
                    font=FONT_BOLD)

    # 表格：表头配色 + 斑马纹 + 选中高亮
    style.configure("Treeview",
                    background=C_CARD, fieldbackground=C_CARD, foreground=C_TEXT,
                    bordercolor=C_LINE, lightcolor=C_CARD, darkcolor=C_CARD,
                    rowheight=26, relief="solid", borderwidth=1)
    style.map("Treeview",
              background=[("selected", "#dbeafe")],
              foreground=[("selected", C_ACCENT_DARK)])
    style.configure("Treeview.Heading",
                    background=C_HEAD, foreground=C_TEXT, font=FONT_BOLD,
                    relief="flat", padding=(8, 6), bordercolor=C_LINE)
    style.map("Treeview.Heading", background=[("active", "#dae4f5")])

    # 复选框 / 单选：文字色跟随背景；indicator 显式配色，别用主题默认
    style.configure("TCheckbutton", background=C_BG, foreground=C_TEXT,
                    focuscolor=C_BG, indicatorbackground=C_CARD,
                    indicatorforeground=C_ACCENT, indicatorcolor=C_ACCENT,
                    bordercolor=C_LINE, lightcolor=C_CARD, darkcolor=C_CARD)
    style.map("TCheckbutton",
              background=[("active", C_BG)],
              foreground=[("disabled", C_MUTED)],
              indicatorbackground=[("selected", C_ACCENT), ("pressed", C_ACCENT_DARK)],
              indicatorforeground=[("selected", "#ffffff")])
    style.configure("Card.TCheckbutton", background=C_CARD, foreground=C_TEXT,
                    focuscolor=C_CARD, indicatorbackground=C_CARD,
                    indicatorforeground=C_ACCENT, indicatorcolor=C_ACCENT,
                    bordercolor=C_LINE, lightcolor=C_CARD, darkcolor=C_CARD)
    style.map("Card.TCheckbutton",
              background=[("active", C_CARD)],
              indicatorbackground=[("selected", C_ACCENT), ("pressed", C_ACCENT_DARK)],
              indicatorforeground=[("selected", "#ffffff")])
    style.configure("TRadiobutton", background=C_BG, foreground=C_TEXT,
                    focuscolor=C_BG, indicatorbackground=C_CARD,
                    indicatorforeground=C_ACCENT, indicatorcolor=C_ACCENT,
                    bordercolor=C_LINE, lightcolor=C_CARD, darkcolor=C_CARD)
    style.map("TRadiobutton",
              background=[("active", C_BG)],
              indicatorbackground=[("selected", C_ACCENT), ("pressed", C_ACCENT_DARK)],
              indicatorforeground=[("selected", "#ffffff")])

    # 滚动条：细一点，别抢视线
    style.configure("Vertical.TScrollbar", background="#dde4ee", troughcolor=C_BG,
                    bordercolor=C_BG, arrowcolor=C_MUTED, relief="flat")
    style.map("Vertical.TScrollbar", background=[("active", "#c3cfdf")])

    style.configure("TSeparator", background=C_LINE_SOFT)
    style.configure("Status.TLabel", background="#e9edf4", foreground=C_MUTED,
                    font=FONT_SMALL, padding=(12, 6))

# 类型 -> 中文名（与 CPA-Manager-Plus 的用词保持一致）
TYPE_CHOICES = [
    ("codex", "Codex"),
    ("claude", "Claude"),
    ("gemini", "Gemini"),
    ("openai", "OpenAI 兼容"),
]
TYPE_LABEL = dict(TYPE_CHOICES)

SECTION_ORDER = [
    ("claude-api-key", "Claude 模型"),
    ("codex-api-key", "Codex 模型"),
    ("gemini-api-key", "Gemini 模型"),
    ("openai-compatibility", "OpenAI 兼容模型"),
]
# 只有这三段支持「协议子路径」（openai 段的 base-url 形态不同，不走这里）
BASE_PATH_SECTIONS = ("gemini-api-key",)
# 声明模式。第三项「auto」只在**未声明**的段里出现：它不是一个会写进文件的
# 模式，而是「不声明」这个状态本身 —— 生成时该段按「保留现有 + 自动补齐」处理。
# 为什么必须把它显式列出来：原先未声明的段默认选中 replace，而 replace 的语义是
# 「只写你列的这些」，与生成时实际做的「补齐」完全相反，用户据此判断会严重低估改动。
MODE_AUTO = "auto"
MODE_CHOICES = [
    (MODE_AUTO, "跟随来源目录（自动选择最新、次最新系列并移除过时模型）"),
    ("replace", "这个站只提供下面这些模型（列表 = 白名单，只写这些）"),
    ("append", "标准模型之外，再额外补这些（列表 = 追加项，标准清单照写）"),
]


_CATALOG_CACHE = {"cat": None, "tried": False}
_PLAN_MODELS_CACHE = {"key": None, "val": None}


def _catalog():
    """模型目录，只取一次（4 个段块都要用，别每块都读盘）。"""
    if not _CATALOG_CACHE["tried"]:
        _CATALOG_CACHE["tried"] = True
        try:
            try:
                _CATALOG_CACHE["cat"] = core.fetch_catalog(None, offline=False)
            except Exception:  # noqa: BLE001
                _CATALOG_CACHE["cat"] = core.fetch_catalog(
                    os.path.join(core.program_dir(), "models-cache.json"),
                    offline=True)
        except Exception:  # noqa: BLE001
            _CATALOG_CACHE["cat"] = None
    return _CATALOG_CACHE["cat"]


def plan_models():
    """四类模型清单。**直接调 core.build_plan_models** —— 与注入器同一份逻辑。

    界面若另写一份分档，两边迟早给出不同答案（2026-10-14 实测：预览漏了
    别名派生，claude 段一律少算 4 个）。

    缓存键必须带上「厂商源与声明文件是否已加载」，不能只看目录对象身份：
    select_models 的结果取决于 core.VENDOR_FACTS（gemini 的 group 判据、
    codex 的 visibility=hide）与 core.ACTIVE_ALIAS_SUFFIXES（别名派生）。
    实测踩过：缓存在 _load_vendor_facts() 之前建立，于是 gemini 段永远少
    gemini-4-argon、多一个本该被排掉的 gemini-2.5-pro —— 厂商源缺位时
    select_models 回落到「名字含 pro」判据，把最新一代整个排掉。
    """
    cat = _catalog()
    if not cat:
        return {}
    key = (id(cat),
           len(getattr(core, "VENDOR_FACTS", {}) or {}),
           len(getattr(core, "ACTIVE_ALIAS_SUFFIXES", {}) or {}),
           len(getattr(core, "SITE_SECTIONS", {}) or {}))
    if _PLAN_MODELS_CACHE["key"] != key:
        try:
            _PLAN_MODELS_CACHE["val"] = core.build_plan_models(cat)
        except Exception:  # noqa: BLE001
            _PLAN_MODELS_CACHE["val"] = {}
        _PLAN_MODELS_CACHE["key"] = key
    return _PLAN_MODELS_CACHE["val"] or {}


def write_preview(section, host, existing, mode=None, declared=None,
                  openai_site_exists=False):
    """这段最终会写出哪些模型。**调 core.preview_write**，不另写逻辑。

    mode=None 表示该段未声明 —— 此时写盘走「保留现有 + 补齐」，与声明段不同。
    返回 core.WritePreview；拿不到目录时返回 None。
    """
    pm = plan_models()
    if not pm:
        return None
    try:
        return core.preview_write(
            section, host, pm,
            existing_models=list(existing or ()),
            mode=mode, declared_names=list(declared or ()),
            openai_site_exists=openai_site_exists,
        )
    except Exception:  # noqa: BLE001
        return None


# ---------------------------------------------------------------------------
# 文件读写
# ---------------------------------------------------------------------------

def fit_dialog(win, max_w=0.92, max_h=0.88, min_w=0, min_h=0, shrink=()):
    """
    按内容自适应对话框尺寸，受屏幕比例上限夹紧，并居中。

    为什么要它：写死 geometry("560x460") 在高 DPI 或系统大字体下会把底部
    按钮裁掉 —— 用户实测「管理黑名单」对话框的「保存黑名单 / 取消」只露出
    一半。正确做法是让 Tk 先算出内容的 requested size，用那个数，而不是猜。

    必须在所有子控件 pack/grid 完成之后调用。

    shrink 里的控件（通常是可伸缩的 Text）在高度超限时按超出量减小 height，
    这样按钮永远拿得到空间 —— 否则夹紧窗口会把最后 pack 的按钮挤出去。
    """
    win.update_idletasks()
    sw = win.winfo_screenwidth()
    sh = win.winfo_screenheight()
    cap_w = max(360, int(sw * max_w))
    cap_h = max(260, int(sh * max_h))

    w = max(win.winfo_reqwidth(), min_w)
    h = max(win.winfo_reqheight(), min_h)

    # 宽度超限时，让可伸缩控件先扛（这里只处理高度，宽度交给内部换行/滚动）
    w = min(w, cap_w)
    if h > cap_h and shrink:
        over_lines = (h - cap_h) // 20 + 1        # 每行约 20px
        for ctl in shrink:
            try:
                cur = int(ctl.cget("height"))
            except (tk.TclError, ValueError):
                continue
            newh = max(4, cur - over_lines)
            if newh != cur:
                try:
                    ctl.configure(height=newh)
                except tk.TclError:
                    pass
        win.update_idletasks()
        h = win.winfo_reqheight()
    h = min(h, cap_h)

    x = max(0, (sw - w) // 2)
    y = max(0, (sh - h) // 3)
    win.geometry(f"{w}x{h}+{x}+{y}")
    # 下限 = 内容算出来的尺寸本身（再夹一次屏幕上限）。
    # 原先写 min(w, 420)：w=620 的对话框下限会被压到 420，用户一拉窄就把
    # 字段和按钮裁掉，而这些对话框没有横向滚动条，裁掉就找不回来。
    win.minsize(min(w, cap_w), min(h, cap_h))


def accounts_path():
    return os.path.join(core.program_dir(), "accounts.txt")


def sites_path():
    return os.path.join(core.program_dir(), "custom_models.yaml")


def config_path():
    return os.path.join(core.program_dir(), "config.yaml")


def config_is_v8(path=None):
    """Return whether the on-disk config uses the official V8 layout (read-only)."""
    target = path or config_path()
    try:
        with open(target, "r", encoding="utf-8-sig") as handle:
            text = handle.read()
        module = core._sibling_module("cli_proxy_v8")
        return bool(module and module.is_v8_text(text))
    except (OSError, UnicodeError, core.InjectorError):
        return False
    except Exception:  # noqa: BLE001 - GUI detection must not break startup
        return False


# CLIProxyAPI v8.2.1 v8KeyFamilies.  The GUI only needs this mapping for
# read-only display and health checks; the generator/exporter still validates
# the full official table before touching a file.
_V8_PROVIDER_SECTIONS = {
    "gemini": "gemini-api-key",
    "interactions": "interactions-api-key",
    "vertex": "vertex-api-key",
    "codex": "codex-api-key",
    "claude": "claude-api-key",
    "xai": "xai-api-key",
    "meta": "meta-api-key",
    "openai-compatibility": "openai-compatibility",
}


def output_config_name(*, official, v8_export, input_v8, add_only=False):
    """Mirror the generator's automatic legacy/V8 output naming.

    ``--output-format auto`` preserves a V8 input layout for an official target
    even when the V8 checkbox is off.  The GUI must show and remember the same
    file the CLI actually writes.
    """
    use_v8 = bool(official and (v8_export or input_v8))
    if add_only:
        return "config.official.add-only.v8.yaml" if use_v8 else "config.official.add-only.yaml"
    if official:
        return "config.official.v8.yaml" if use_v8 else "config.official.yaml"
    return "config.new.yaml"


def _text_lines(path):
    """按行读文本（去掉行尾换行符，文件头的 BOM 不算内容）。文件不存在返回 []。"""
    if not os.path.isfile(path):
        return []
    with open(path, "r", encoding="utf-8-sig") as fh:
        return [line.rstrip(chr(10)).rstrip(chr(13)) for line in fh]


def _account_fields(line):
    return [p.strip() for p in next(csv.reader([line.strip()], strict=True))]


def _account_error_text(message, path):
    """生成器对账号表的报错 -> 可以放进弹窗的文字：其中不得带出密钥。

    报错里可能原样带着某一列的内容（「未知类型 'xxx'」）。列写串了的时候，那一列就是
    密钥。所以把文件里凡是可能是密钥的字段都从报错里抹掉：第 2 列（密钥列）一律抹；
    其它列里 12 个字符以上、既不是合法类型也不是 http(s) 地址的也抹。行号留着，足够定位；
    写错的类型名（都很短）照常显示。
    """
    known = set(getattr(core, "TYPE_TO_SECTION", ())) | set(getattr(core, "TYPE_ALIASES", ()))
    try:
        lines = _text_lines(path)
    except (OSError, UnicodeDecodeError):
        lines = []
    hidden = set()
    for line in lines:
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        try:
            fields = [p.strip() for p in next(csv.reader([s]))]
        except (csv.Error, StopIteration):
            fields = [s]
        for column, value in enumerate(fields):
            if value.lower() in known:
                continue
            if column == 1:
                if len(value) < 4:
                    continue
            elif len(value) < 12 or (column == 0 and value.lower().startswith(("http://", "https://"))
                                     and not any(ch.isspace() for ch in value)):
                continue
            hidden.update((value, value.lower()))
    text = str(message)
    for value in sorted(hidden, key=len, reverse=True):
        text = text.replace(value, "[已隐去]")
    return text


def account_url_problem(url, types):
    """按生成器的口径检查一个账号的上游地址。返回原因；没有问题返回空串。

    生成器对每个类型各归一一次地址（core.normalize_base_url），端口不是数字、带查询参数、
    带空格、不是 http(s) 的一律拒绝。界面在收下一个地址之前先问它：不问的话地址照样写进
    账号表，下次启动整张表读取失败，而出错的那一行在界面里已经改不了了。
    类型名不归这里管（不认识的类型由生成器报），原因里也不带地址和密钥的内容。
    """
    aliases = getattr(core, "TYPE_ALIASES", {})
    for kind in types or ():
        kind = str(kind).strip().lower()
        section = core.TYPE_TO_SECTION.get(aliases.get(kind, kind))
        if section is None:
            continue
        try:
            core.normalize_base_url(str(url), section)
        except core.InjectorError as exc:
            return str(exc).splitlines()[0]
        except (ValueError, TypeError):
            return "上游地址的写法不对（应为 https://主机名 或 https://主机名:端口/路径）"
    return ""


def _url_for_message(url):
    """弹窗里用来指认「是哪一个账号」的地址；不适合显示时返回空串。

    只留协议和主机（含端口）：账号密码、路径、问号后面的参数都可能夹带令牌，一律不显示。
    不以 http(s):// 开头的长内容、带空白的内容也不显示 —— 列填串了的时候，地址一栏里
    放的就是密钥（与 _account_error_text 对第 1 列的处理同一个口径）。
    """
    text = str(url).strip()
    if any(ch.isspace() for ch in text):
        return ""
    scheme, mark, rest = text.partition("://")
    if not mark:
        scheme, rest = "", text
    if len(text) >= 12 and (scheme.lower() not in ("http", "https")):
        return ""
    cut = min((rest.find(ch) for ch in "/?#" if ch in rest), default=len(rest))
    authority, more = rest[:cut], rest[cut:]
    if "@" in authority:
        authority = "…@" + authority.rpartition("@")[2]
    shown = (scheme + mark if mark else "") + authority + ("/…" if more.strip("/") else "")
    return shown if len(shown) <= 80 else shown[:77] + "…"


def _account_for_message(number, url):
    """「是哪一个账号」：账号表里的第几个，地址能显示时带上地址。

    序号是账号表里从上往下的顺序；账号页默认按站分组显示，顺序与此不同，所以在地址
    不能显示时把怎么对上号一并说了。
    """
    shown = _url_for_message(url)
    if shown:
        return "账号表里第 %d 个账号（地址 %s）" % (number, shown)
    return ("账号表里第 %d 个账号（它的地址一栏不像网址，这里不显示；"
            "在账号页取消「按站分组显示」后从上往下数）" % number)


def load_accounts_file(path):
    """读账号表 -> [{"url","key","types":[...]}]。忽略空行与 # 注释。

    读得出来的标准以命令行生成器为准（core.read_accounts）：它会拒绝的行 —— 列数不够
    （分隔符写成了空格或制表符）、密钥为空、类型不认识 —— 在这里同样算读取失败并抛异常，
    而不是把那一行悄悄跳过。跳过的后果是界面显示的账号比文件里少，点一次生成，
    少掉的那些行就从磁盘上消失了。
    只有注释或完全空白的文件不算失败：那是还没填账号的正常状态。
    """
    rows = []
    if not os.path.isfile(path):
        return rows
    with open(path, "rb") as fh:
        raw = fh.read()
    if raw[:3] == b"\xef\xbb\xbf":
        raw = raw[3:]
    # 不是 UTF-8 时由 core 给出「看起来像 GBK，请另存为 UTF-8」这样能照着做的说明。
    for number, line in enumerate(core.decode_text(raw, path).splitlines(), start=1):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        try:
            parts = _account_fields(s)
        except csv.Error:
            raise core.InjectorError(f"第 {number} 行引号不成对（含逗号的字段要用一对英文双引号括起来）") from None
        if len(parts) < 3:
            raise core.InjectorError(
                f"第 {number} 行字段不足。每行至少 3 列：上游地址,API密钥,类型（列之间用英文逗号分隔）")
        types = [t.lower() for t in parts[2:] if t]
        # 地址的问题在这里逐行查，为的是报错能带行号：生成器是读完整张表之后才归一地址的，
        # 它的原话（「上游端口不是有效数字」）不说是哪一行，几十行账号里无从找起。
        problem = account_url_problem(parts[0], types) if parts[0] and parts[1] else ""
        if problem:
            raise core.InjectorError(f"第 {number} 行的上游地址有问题：{problem}")
        rows.append({"url": parts[0], "key": parts[1], "types": types})
    if rows:
        sink = io.StringIO()     # 生成器的重复行提示此时没有地方显示，也不该打到控制台
        # 这里只借生成器的判断，不留副作用：它边读边把第 2 列登记成「密钥」供日志打码用，
        # 列写串了的文件会让 codex、claude 这样的类型名进名单，之后日志里这几个词全被打码。
        # 真正开始生成时生成器会自己重新登记。
        secrets = getattr(core, "_KNOWN_SECRETS", None)
        before = set(secrets) if isinstance(secrets, set) else None
        try:
            with contextlib.redirect_stdout(sink), contextlib.redirect_stderr(sink):
                core.read_accounts(path)
        except Exception as exc:  # noqa: BLE001
            raise core.InjectorError(_account_error_text(exc, path)) from None
        finally:
            if before is not None:
                secrets.clear()
                secrets.update(before)
    return rows


_ACCOUNTS_DEFAULT_HEAD = (
    "# 上游账号表（由图形界面维护）",
    "# 每行格式：上游地址,API密钥,类型[,类型...]",
    "# 类型可写：codex / claude / gemini / openai",
)


def _account_layout(path):
    """把现有账号表拆成 (文件头, [账号行...], 文件尾)。

    账号行 = {"gap": 它上方紧挨着的注释与空行, "ident": (地址, 密钥), "types": [...], "raw": 原文}。
    文件头 = 第一条账号行之前的全部行；文件尾 = 最后一条账号行之后的全部行。
    """
    head, rows, gap = None, [], []
    try:
        lines = _text_lines(path)
    except (OSError, UnicodeDecodeError):
        lines = []
    for line in lines:
        s = line.strip()
        if not s or s.startswith("#"):
            gap.append(line)
            continue
        try:
            parts = _account_fields(s)
        except (csv.Error, StopIteration):
            parts = []
        if head is None:
            head, gap = gap, []
        rows.append({"gap": gap, "raw": line,
                     "ident": (parts[0], parts[1]) if len(parts) >= 2 else None,
                     "types": [t.lower() for t in parts[2:] if t]})
        gap = []
    if head is None:
        return gap, rows, []
    return head, rows, gap


def save_accounts_file(rows, path, anchor_from=None):
    """
    写账号表。与站点声明同一套写法：内容没变不写，变了先留备份再整体替换。

    用户写在文件里的东西都留在原位：
      · 文件头（第一条账号之前的注释）原样保留；没有文件头才用默认的三行说明。
      · 账号行上方的注释 / 空行跟着那一条账号走；账号被删掉时，它上方的注释
        顺延到后面还在的那条账号上方，没有就放到文件末尾 —— 注释可能是一组账号的
        分组说明或一条被注释掉的停用账号，宁可留着也不能因为点一次生成就消失。
      · 没被界面改过的账号行按原文写回（不重排空格、不改大小写），所以什么都没改时
        文件一个字节都不变。
      · 在界面里就地改了地址或密钥的账号，仍算原来那一行（按位置认），注释不挪走。
    anchor_from：从哪个文件取上面这些原有内容，默认就是 path 自己。预览时写的是临时副本，
                 传真实文件的路径，副本的行号才与真实文件一致（生成器报错带行号）。
    """
    head, old_rows, tail = _account_layout(anchor_from or path)

    def has_note(block):
        return any(line.strip().startswith("#") for line in block)

    if not has_note(head):
        head = list(_ACCOUNTS_DEFAULT_HEAD) + [""]
    elif not old_rows:
        # 只有说明、还没有账号的文件：说明与账号之间留一个空行（界面一直是这么写的）。
        while head and not head[-1].strip():
            head.pop()
        head = head + [""]

    pool = {}
    for old in old_rows:
        pool.setdefault(old["ident"], []).append(old)
    kept = []
    for r in rows:
        queue = pool.get((r["url"], r["key"]))
        old = queue.pop(0) if queue else None
        if old is not None:
            old["kept"] = True
        kept.append(old)
    position = {id(old): index for index, old in enumerate(old_rows)}
    for n, old in enumerate(kept):
        if old is not None:
            continue
        # 对不上的新行：紧跟在上一行原来的位置之后、且那个位置的旧行也没人认领，
        # 就是同一行被就地改了地址或密钥。
        if n == 0:
            index = 0
        elif kept[n - 1] is not None:
            index = position[id(kept[n - 1])] + 1
        else:
            continue
        if index < len(old_rows) and not old_rows[index].get("kept"):
            old_rows[index]["kept"] = True
            kept[n] = old_rows[index]
    carried = []
    for old in old_rows:
        if old.get("kept"):
            old["gap"] = carried + old["gap"]
            carried = []
        elif has_note(old["gap"]):
            carried = carried + old["gap"]
    tail = carried + tail

    lines = list(head)
    for r, old in zip(rows, kept):
        if old is not None:
            lines.extend(old["gap"])
            if old["ident"] == (r["url"], r["key"]) and old["types"] == list(r["types"]):
                lines.append(old["raw"])
                continue
        record = io.StringIO(newline="")
        csv.writer(record, lineterminator="\n").writerow([r["url"], r["key"]] + list(r["types"]))
        lines.append(record.getvalue().rstrip("\n"))
    lines.extend(tail)
    if not rows:
        # 一条账号都没有时，文件就是一段说明加一个空行。先写成这个样子，下次读入再保存才不会又变一次。
        while lines and not lines[-1].strip():
            lines.pop()
        lines.append("")
    _write_text_with_backup(path, "\n".join(lines) + "\n")


def load_failure_text(errors):
    """启动时有输入文件读取失败时给用户看的说明。errors: {文件说明: 原因}。"""
    rows = chr(10).join("  · %s：%s" % (name, str(reason).splitlines()[0][:300] if str(reason) else "读取失败")
                        for name, reason in errors.items())
    return ("下面的文件没有读出来，界面里现在显示的不是它的真实内容：" + chr(10) + chr(10) + rows
            + chr(10) + chr(10)
            + "这时生成会把这个文件覆盖成空的，所以修好之前不能生成。" + chr(10)
            + "请按上面的提示改好文件，然后重新打开本程序。")


def _reason_rows(problems):
    return chr(10).join("  · %s：%s" % (name, str(reason).splitlines()[0][:300] if str(reason) else "生成器不接受")
                        for name, reason in problems.items())


def load_refusal_text(refusals, merged_hosts=()):
    """启动时「界面读得出、生成器不接受」的文件的说明。refusals: {文件说明: 生成器的原因}。

    这与读取失败是两回事，话不能说成一样：文件读出来了，界面里显示的就是它的内容，
    不存在「生成会把它覆盖成空的」这回事；要说清的是哪一项不行、在哪里改、改完会怎样。
    merged_hosts：文件里有不止一条记录的站。界面把它们并成一条显示，这件事要当面说，
    否则写回文件时「同一段只留了前一条」是使用者不知情的改动。
    """
    text = ("下面的文件界面读出来了，界面里显示的就是它的内容；但其中有生成器不接受的写法：" + chr(10) + chr(10)
            + _reason_rows(refusals) + chr(10) + chr(10)
            + "可以直接在界面里把上面点名的那一项改正。点生成时会先检查将要写出的内容：" + chr(10)
            + "通过了才改写文件并生成（改写前的原件留在同名的 .bak 里），不通过就不改动任何文件。" + chr(10)
            + "界面里看不到的内容（例如写错的段名）在界面里改不了，请用编辑器改好文件后重新打开本程序。")
    if merged_hosts:
        text += (chr(10) + chr(10) + "另外，" + "、".join(merged_hosts) + " 在文件里各有不止一条记录。"
                 "界面把同一个站的记录并成一条显示，同一段重复声明的只保留前一条；"
                 "生成时写回的是合并后的结果。")
    return text


def generation_refusal_text(problems):
    """点生成时，将要写出的内容没有通过生成器的检查。problems: {文件说明: 原因}。"""
    return ("将要写出的内容里有生成器不接受的写法，所以没有生成，账号表和站点声明也都没有改动：" + chr(10) + chr(10)
            + _reason_rows(problems) + chr(10) + chr(10)
            + "请在界面里把上面点名的那一项改正（改名、删掉或重新填写）后再点生成。" + chr(10)
            + "界面里看不到的内容（例如写错的段名）请用编辑器改好文件，然后重新打开本程序。")


class GeneratorRefusal(Exception):
    """将要写出的内容生成器不接受。problems: {文件说明: 原因}。抛出时真实文件一个字节都没动。"""

    def __init__(self, problems):
        super().__init__(generation_refusal_text(problems))
        self.problems = dict(problems)


# core.load_sites 会整体改写的模块级状态（它开头的 global 声明里列的那些）。
# 检查临时副本只是借它的判断：检查前记下，检查完放回。不放回的话，一次没通过的检查
# 会把这些状态留在「读到一半」的样子，界面上各段「生成后会有哪些模型」的预览跟着变。
_CORE_SITE_STATE = ("SITE_SECTIONS", "ACTIVE_ALIAS_SUFFIXES", "ACTIVE_STRIPPABLE_SUFFIXES", "DERIVE_FIELDS",
                    "SITES_SOURCE", "PROBE_ENABLED_HOSTS", "PROBE_DENY_EXTRA", "PROBE_DENY_PROBLEM",
                    "PROBE_ALL", "UPDATE_ENABLED_HOSTS", "THINKING_LEVELS_ALLOWED")


def _staged_account_reason(exc, accounts_file):
    """生成器对临时账号表的报错 -> 给使用者看的原因：不带密钥、不带临时路径，指明是哪个账号。

    生成器的报错以「路径:行号」开头。那是临时副本里的行号，使用者看不到那份副本，
    所以换成「账号表里第几个账号」并带上它的地址，在界面的账号页里就能找到它。
    """
    reason = _account_error_text(exc, accounts_file)
    found = re.search(re.escape(accounts_file) + r":(\d+)\s*", reason)
    if found:
        where = "将要写出的账号表第 %s 行" % found.group(1)
        try:
            lines = _text_lines(accounts_file)[:int(found.group(1))]
            ordinal = sum(1 for line in lines if line.strip() and not line.strip().startswith("#"))
            fields = _account_fields(lines[-1])
        except (OSError, UnicodeDecodeError, IndexError, csv.Error, StopIteration):
            ordinal, fields = 0, []
        if ordinal and fields:
            where = _account_for_message(ordinal, fields[0])
        reason = reason[:found.start()] + where + "：" + reason[found.end():]
    return reason.replace(accounts_file, "accounts.txt")


def generator_refusals(rows, sites, accounts_file, sites_file):
    """用生成器自己的读法检查将要交给它的两份文件。返回 {文件说明: 原因}；空字典 = 都接受。

    为什么要有这一步：界面的读法比生成器宽，界面里能填出来、能显示出来的内容不一定是
    生成器接受的。等生成器在运行中报错就晚了 —— 那时文件已经被改写，下次启动它被判为
    生成器不接受的文件。所以改写之前先问一遍，不通过就一个字节都不动。
    原因里指明是哪一项（哪个账号、哪个站哪一段的第几个模型），不带密钥。
    rows / sites 是界面里的数据，用来指认账号和抹掉按密钥写的属性键；两个文件是照这些
    数据写出的副本。
    """
    problems = {}
    bad = []
    for number, row in enumerate(rows or (), start=1):
        reason = account_url_problem(row.get("url", ""), row.get("types") or ())
        if reason:
            bad.append("%s：%s" % (_account_for_message(number, row.get("url", "")), reason))
    if bad:
        problems["账号表 accounts.txt"] = "；".join(bad[:3]) + ("；另有 %d 个" % (len(bad) - 3) if len(bad) > 3 else "")
    sink = io.StringIO()         # 检查时的告警不显示：真正生成时生成器会在运行记录里再说一遍
    secrets = getattr(core, "_KNOWN_SECRETS", None)
    known_secrets = set(secrets) if isinstance(secrets, set) else None
    state = {name: getattr(core, name) for name in _CORE_SITE_STATE if hasattr(core, name)}
    try:
        with contextlib.redirect_stdout(sink), contextlib.redirect_stderr(sink):
            if rows and not bad:
                try:
                    core.read_accounts(accounts_file)
                except Exception as exc:  # noqa: BLE001
                    problems["账号表 accounts.txt"] = _staged_account_reason(exc, accounts_file)
            try:
                core.load_sites(sites_file, _CATALOG_CACHE.get("cat") or {})
            except Exception as exc:  # noqa: BLE001
                reason = core.redact_sensitive(str(exc)).replace(sites_file, "custom_models.yaml")
                for site in sites or ():
                    for body in (site.get("sections") or {}).values():
                        for secret in body.get("key_props") or {}:
                            reason = reason.replace(str(secret), "[已隐去]")
                problems["站点声明 custom_models.yaml"] = reason
    finally:
        for name, value in state.items():
            setattr(core, name, value)
        if known_secrets is not None:
            secrets.clear()
            secrets.update(known_secrets)
    # 生成器的原话里可能照抄了某一项的内容（「模型名含非法字符 '…'」）。账号表里的密钥
    # 不管出现在哪一句里都抹掉；类型名那样的短词不算密钥（列填串时密钥栏里会是它们）。
    type_names = set(core.TYPE_TO_SECTION) | set(getattr(core, "TYPE_ALIASES", ()))
    keys = {str(row.get("key") or "") for row in rows or ()}
    for key in sorted((k for k in keys if len(k) >= 4 and k.lower() not in type_names), key=len, reverse=True):
        for name in problems:
            problems[name] = problems[name].replace(key, "[已隐去]")
    return problems


def stage_generation_inputs(rows, glob, sites, accounts, declarations, preview=False):
    """把界面里的账号和站点声明写成生成器要读的两份文件。返回 (账号表, 声明, 临时目录或 None)。

    先写到一个临时目录，用生成器自己的读法过一遍（generator_refusals）；不通过就抛
    GeneratorRefusal，真实文件不动。通过之后：预览直接用这两份临时副本（真实文件仍然
    不动）；正式生成才照同样的内容改写真实文件。
    """
    resource = tempfile.TemporaryDirectory(prefix="cpa-preview-" if preview else "cpa-check-")
    acc_target = os.path.join(resource.name, "accounts.txt")
    site_target = os.path.join(resource.name, "custom_models.yaml")
    try:
        save_accounts_file(rows, acc_target, anchor_from=accounts)
        save_sites_file(glob, sites, site_target, anchor_from=declarations)
        problems = generator_refusals(rows, sites, acc_target, site_target)
        if problems:
            raise GeneratorRefusal(problems)
        if preview:
            return acc_target, site_target, resource
        save_accounts_file(rows, accounts)
        save_sites_file(glob, sites, declarations)
    except BaseException:
        resource.cleanup()
        raise
    resource.cleanup()
    return accounts, declarations, None


_SITE_KEYS = ("host", "note", "probe", "update", "sections")
_SECTION_KEYS = ("mode", "models", "base-path", "verified-on", "source", "props", "key-props")


def load_sites_file(path):
    """读站点声明 -> (global字典, [站点])。文件不存在返回 ({}, [])。

    界面不认识的键（顶层、站级、段级）原样带着，保存时写回，不因为经过界面而丢失。
    顶层的未知键放在 global 字典的 "__extra__" 里，保存时取出。

    YAML 能解析但结构不对的文件（漏写 sites:、sites 写成映射、models 写成一个字符串……）
    一律抛异常，不当成「空声明」读进来：读成空的，界面不会提示，点一次生成就把整份
    声明覆盖成空的。口径与生成器的 core.load_sites 一致。
    空文件、整份都是注释的文件不算错 —— 那是还没写声明的正常状态。
    """
    if not os.path.isfile(path):
        return {}, []
    try:
        import yaml
    except ImportError:
        return {}, []
    with open(path, "r", encoding="utf-8-sig") as fh:
        doc = yaml.safe_load(fh)
    if doc is None:
        return {}, []
    if not isinstance(doc, dict):
        raise core.InjectorError("站点声明文件顶层必须是映射（是不是漏写了 sites: 这一行）")
    glob = doc.get("global") or {}
    if not isinstance(glob, dict):
        raise core.InjectorError("global 必须是映射")
    glob = dict(glob)
    if "probe-all" in glob and not isinstance(glob["probe-all"], bool):
        raise core.InjectorError("global.probe-all 必须为 true 或 false，不能加引号")
    # 禁探名单的写法以生成器为准（core._probe_deny_hosts）：它拒绝的，这里同样算读取失败。
    # 标量写法（probe-deny: example.com）读进来是一个字符串；照单全收的话，后面把它当
    # 「一组主机」用时会被拆成一个个字符 —— 名单里全是单个字母，真正要禁的站反而不在里面，
    # 「管理黑名单」里看到的也是一列字母。
    if glob.get("probe-deny") is not None:
        if not isinstance(glob["probe-deny"], list):
            raise core.InjectorError("global.probe-deny 必须是列表（每个站一行，以「- 」开头）")
        try:
            core._probe_deny_hosts(glob["probe-deny"])
        except ValueError:
            raise core.InjectorError("global.probe-deny 里有无法识别的主机") from None
    top_extra = {k: v for k, v in doc.items() if k not in ("version", "global", "sites")}
    if top_extra:
        glob["__extra__"] = top_extra
    sites = []
    by_host = {}
    declared = doc.get("sites")
    if declared is None:
        declared = []
    if not isinstance(declared, list):
        raise core.InjectorError("sites 必须是列表（每个站一条，以「- host: 域名」开头）")
    for number, s in enumerate(declared, start=1):
        if not isinstance(s, dict):
            raise core.InjectorError(f"sites 第 {number} 条必须是映射（以「- host: 域名」开头）")
        if "probe" in s and not isinstance(s["probe"], bool):
            raise core.InjectorError("站点 probe 必须为 true 或 false，不能加引号")
        if "update" in s and not isinstance(s["update"], bool):
            raise core.InjectorError("站点 update 必须为 true 或 false，不能加引号")
        host = s.get("host")
        if not host or isinstance(host, (dict, list)):
            raise core.InjectorError(f"sites 第 {number} 条缺少 host")
        # host 一律按文本处理（生成器也是这样）：纯数字的 host 读成整数的话，
        # 下拉框排序、与账号表的域名比较都会出错。
        host = str(host)
        declared_sections = s.get("sections")
        if declared_sections is None:
            declared_sections = {}
        if not isinstance(declared_sections, dict):
            raise core.InjectorError(f"{host}: sections 必须是映射")
        secs = {}
        for sec, body in declared_sections.items():
            if not isinstance(body, dict):
                raise core.InjectorError(f"{host}/{sec}: 段声明必须是映射")
            declared_models = body.get("models")
            if declared_models is None:
                declared_models = []
            if not isinstance(declared_models, list):
                raise core.InjectorError(f"{host}/{sec}: models 必须是列表（每个模型一行，以「- 」开头）")
            models = []
            for m in declared_models:
                if isinstance(m, str):
                    models.append({"name": m})
                elif isinstance(m, dict):
                    # 没写 name 的模型条目界面显示不了（列表里每一行就是模型名），保存时也
                    # 写不回去；生成器同样拒绝。算读取失败，而不是带着它启动。
                    if m.get("name") in (None, "") or isinstance(m.get("name"), (dict, list)):
                        raise core.InjectorError(f"{host}/{sec}: models 里有一项没有写模型名（name）")
                    models.append(dict(m))
                else:
                    raise core.InjectorError(f"{host}/{sec}: models 里的每一项必须是模型名或映射")
            declared_key_props = body.get("key-props") or {}
            # 密钥下面不是映射的写法界面表示不了。跳过它 = 这一项不显示，保存时也不写回，
            # 等于从文件里悄悄删掉；所以算读取失败（生成器同样拒绝这种写法）。不带出密钥。
            if not isinstance(declared_key_props, dict) or any(
                    not isinstance(v, dict) for v in declared_key_props.values()):
                raise core.InjectorError(f"{host}/{sec}: key-props 必须是映射，每个密钥下面也必须是映射")
            secs[sec] = {
                "mode": body.get("mode", "append"),
                "models": models,
                "base_path": body.get("base-path") or "",
                "verified_on": str(body.get("verified-on") or ""),
                "source": body.get("source") or "",
                "props": dict(body.get("props") or {}),
                # 按键属性覆盖：{api-key: {字段: 值}}。与 props 并存，
                # 按键优先。CPA 侧 priority/weight/prefix 都是逐条目字段，
                # 按 key 各自不同是合法的。
                "key_props": {str(k): dict(v) for k, v in declared_key_props.items()},
            }
            extra = {k: v for k, v in body.items() if k not in _SECTION_KEYS}
            if extra:
                secs[sec]["extra"] = extra
            # 手写的日期（verified-on: 2026-11-01，不带引号）读进来是日期对象，不是文字。
            # 界面只显示它、从不修改，所以把原值留着，保存时原样写回（见 save_sites_file）。
            if body.get("verified-on") and not isinstance(body["verified-on"], str):
                secs[sec]["verified_on_raw"] = body["verified-on"]
        site = {
            "host": host,
            "note": s.get("note", "") or "",
            # 线上检测开关（站级，默认关）。禁探名单内的站即使这里写 true
            # 也不会被探测 —— 拒绝是在 probe.py 的代码层做的，不靠界面置灰。
            "probe": s.get("probe") is True,
            # 模型更新开关（站级，默认关）：每次生成都按本声明更新该站模型，不发检测请求。
            "update": s.get("update") is True,
            "sections": secs,
        }
        # 文件里显式写了 probe: false / update: false 的，保存时照样写回。
        # 不记的话这一行连同它上面的说明注释会在第一次保存时消失。
        if "probe" in s:
            site["probe_explicit"] = True
        if "update" in s:
            site["update_explicit"] = True
        extra = {k: v for k, v in s.items() if k not in _SITE_KEYS}
        if extra:
            site["extra"] = extra
        known = by_host.get(site["host"]) if site["host"] else None
        if known is None:
            sites.append(site)
            if site["host"]:
                by_host[site["host"]] = site
            continue
        # 同一个站在文件里出现了两条记录（早先版本的界面会写出这种文件）：并成一条。
        # 两条都声明了同一段时保留前一条 —— 界面一直只显示前一条。
        for flag in ("probe", "update"):
            known[flag] = bool(known.get(flag) or site.get(flag))
        for flag in ("probe_explicit", "update_explicit"):
            if site.get(flag):
                known[flag] = True
        if not known.get("note"):
            known["note"] = site["note"]
        for sec, body in secs.items():
            known["sections"].setdefault(sec, body)
        if site.get("extra"):
            merged = dict(site["extra"])
            merged.update(known.get("extra") or {})
            known["extra"] = merged
    return glob, sites


def _repeated_site_hosts(path):
    """声明文件里有不止一条记录的站（按出现顺序）。读不出来就返回空列表。

    load_sites_file 把同一个站的多条记录并成一条。启动时要把这件事告诉使用者
    （见 load_refusal_text），所以单独数一遍；只在生成器不接受这份文件时才用得到。
    """
    try:
        import yaml
        with open(path, "r", encoding="utf-8-sig") as fh:
            doc = yaml.safe_load(fh)
        seen, repeated = set(), []
        for record in (doc.get("sites") or []) if isinstance(doc, dict) else []:
            host = str(record.get("host")) if isinstance(record, dict) and record.get("host") else ""
            if host and host in seen and host not in repeated:
                repeated.append(host)
            seen.add(host)
        return repeated
    except Exception:  # noqa: BLE001
        return []


# 本次运行里已经留过备份的文件（规范化后的绝对路径）。见 _write_text_with_backup。
_BACKED_UP = set()
# 这些文件各自上一次由本程序写出的内容（只记摘要）。用来认出「程序开着时被别人改过」。
_LAST_WRITTEN = {}
# 改写时另存过程序外改动的说明，等生成页取走写进运行记录（take_write_notes）。
_WRITE_NOTES = []


def take_write_notes():
    """取走并清空改写文件时攒下的说明（每条一句话，面向使用者）。"""
    notes = list(_WRITE_NOTES)
    del _WRITE_NOTES[:]
    return notes


def _plain_text(text):
    """去掉文件头 BOM、把 CRLF 统一成 LF：只差这些的两份内容算同一份。"""
    if text.startswith(chr(0xFEFF)):
        text = text[1:]
    return text.replace(chr(13) + chr(10), chr(10))


def _text_digest(text):
    return hashlib.sha256(_plain_text(text).encode("utf-8", "surrogatepass")).hexdigest()


def _same_bytes(first, second):
    try:
        with open(first, "rb") as one, open(second, "rb") as two:
            return one.read() == two.read()
    except OSError:
        return False


def _set_aside(path):
    """把 path 现在的内容另存成一个带时间戳的新文件，返回新文件名。已有的文件一个都不覆盖。"""
    stamp = time.strftime("%Y%m%d-%H%M%S")
    for attempt in range(1, 1000):
        target = "%s.%s%s.bak" % (path, stamp, "" if attempt == 1 else "-%d" % attempt)
        try:
            # "x"：文件已存在就失败。同一秒里另存两次、或者那个名字已经有人用了，都换下一个名字。
            copy_to = open(target, "xb")
        except FileExistsError:
            continue
        try:
            with copy_to, open(path, "rb") as source:
                shutil.copyfileobj(source, copy_to)
        except OSError:
            # 写了一半的副本不留：留着会被当成一份完整的备份。
            try:
                os.unlink(target)
            except OSError:
                pass
            raise
        return target
    raise FileExistsError(17, "带时间戳的备份文件名都被占用了")


def _write_text_with_backup(path, text):
    """写文件：内容没变就不动；变了先留备份，再整体替换（不会留下写了一半的文件）。

    备份规则：`<文件名>.bak` 是**本次打开程序后第一次改写之前**的内容，
    同一次运行里之后的改写不再动它（除非 .bak 被人删掉了，那就按当时的内容重新留一份）。
    为什么不是「每次改写都把上一版存成 .bak」：那样连着改写两次，.bak 里就只剩第一次
    改写的结果，真正的原件没了 —— 如果第一次改写写出的内容本身有问题，这是唯一能
    找回原件的地方，不能被顶掉。

    之后的改写只有一种情况还要再留一份：磁盘上的内容既不是本程序上次写出的、也不是
    .bak 里那一份，也就是程序开着的时候文件被别人改过（界面不会重新读文件，这次改写
    会把那些改动整份盖掉）。这时把磁盘上的内容另存为 `<文件名>.<时间戳>.bak`，不动
    `.bak`、不覆盖任何已有的文件，并留一句说明给运行记录（take_write_notes）。

    备份写不出来（.bak 只读、磁盘满）就不改写原文件，直接报错：没有备份的覆盖不做。

    只差换行符（CRLF / LF、末尾少一个换行）或文件头 BOM 的不算变化，文件原样不动；
    确实要改写时保留原有的 BOM。
    """
    marker = os.path.normcase(os.path.abspath(path))
    previous = None
    if os.path.isfile(path):
        try:
            with open(path, "r", encoding="utf-8", newline="") as fh:
                previous = fh.read()
        except (OSError, UnicodeDecodeError):
            previous = None
        if previous is not None:
            had_bom = previous.startswith(chr(0xFEFF))
            plain = (previous[1:] if had_bom else previous).replace(chr(13) + chr(10), chr(10))
            if plain == text or plain + chr(10) == text:
                return
            if had_bom:
                text = chr(0xFEFF) + text
        name = os.path.basename(path)
        if marker not in _BACKED_UP or not os.path.isfile(path + ".bak"):
            try:
                shutil.copyfile(path, path + ".bak")
            except OSError as exc:
                raise OSError(
                    f"写不出备份文件 {name}.bak（{exc.strerror or exc}），"
                    f"{name} 没有改动。请检查这个备份文件是否只读或被占用。") from None
            _BACKED_UP.add(marker)
        elif not ((previous is not None and _text_digest(previous) == _LAST_WRITTEN.get(marker))
                  or _same_bytes(path, path + ".bak")):
            try:
                aside = _set_aside(path)
            except OSError as exc:
                raise OSError(
                    f"{name} 在本程序打开期间被别的程序改过，改写前要先把它另存一份，但写不出来"
                    f"（{exc.strerror or exc}）。{name} 没有改动。请检查这个文件夹能不能新建文件。") from None
            _WRITE_NOTES.append(
                f"{name} 在本程序打开期间被别的程序改过（磁盘上的内容不是本程序上次写出的）。"
                f"界面不会重新读取文件，这次按界面里的内容把它整份改写；改写前磁盘上的那一份"
                f"已另存为 {os.path.basename(aside)}，需要其中手工改动的请到那里取回。")
    folder = os.path.dirname(os.path.abspath(path))
    handle, temporary = tempfile.mkstemp(prefix=".cpa-write-", suffix=".tmp", dir=folder)
    try:
        with os.fdopen(handle, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise
    if marker in _BACKED_UP:
        _LAST_WRITTEN[marker] = _text_digest(text)


def save_sites_file(glob, sites, path, anchor_from=None):
    """
    写站点声明。保留 global 原样，只重写 sites。

    anchor_from：从哪个文件读「注释块 -> 锚点行」的对应关系。
                 默认 None = 用 path 自己（原地重写时保住原有注释）。
                 传别的路径可以拿一份带完整注释的模板来补注释
                 （用户文件被早期版本抹过注释时，就是这么补回来的）。
    """
    import yaml
    doc = {"version": 1}
    glob = dict(glob or {})
    top_extra = glob.pop("__extra__", None)
    if glob:
        doc["global"] = glob
    out_sites = []
    for s in sites:
        secs = {}
        for sec, b in s["sections"].items():
            entry = {"mode": b["mode"]}
            if b.get("base_path"):
                entry["base-path"] = b["base_path"]
            if b.get("verified_on"):
                # 文件里不带引号的日期按原来的类型写回。按文字写的话保存出来会多一对引号：
                # 一份没人改过的手写文件第一次保存就被改写一行。生成器读这个键时两种写法
                # 等价（都转成文字），所以这里只是不去动它。
                raw = b.get("verified_on_raw")
                entry["verified-on"] = (raw if raw is not None and str(raw) == b["verified_on"]
                                        else b["verified_on"])
            if b.get("source"):
                entry["source"] = b["source"]
            if b.get("props"):
                entry["props"] = dict(b["props"])
            if b.get("key_props"):
                entry["key-props"] = {k: dict(v)
                                      for k, v in b["key_props"].items() if v}
            ms = []
            for m in b["models"]:
                # Presence carries intent: false/empty/null may explicitly
                # override inherited metadata, so serialization must keep it.
                extra = {k: copy.deepcopy(v) for k, v in m.items() if k != "name"}
                ms.append({"name": m["name"], **extra} if extra else m["name"])
            entry["models"] = ms
            for key, value in (b.get("extra") or {}).items():
                entry.setdefault(key, copy.deepcopy(value))
            secs[sec] = entry
        site = {"host": s["host"]}
        if s.get("note"):
            site["note"] = s["note"]
        if s.get("probe") or s.get("probe_explicit"):
            site["probe"] = bool(s.get("probe"))
        if s.get("update") or s.get("update_explicit"):
            site["update"] = bool(s.get("update"))
        for key, value in (s.get("extra") or {}).items():
            site.setdefault(key, copy.deepcopy(value))
        site["sections"] = secs
        out_sites.append(site)
    doc["sites"] = out_sites
    for key, value in (top_extra or {}).items():
        doc.setdefault(key, copy.deepcopy(value))

    blocks = _load_comment_blocks(anchor_from or path)
    dump = dict(allow_unicode=True, sort_keys=False, default_flow_style=False)
    body = yaml.safe_dump(doc, **dump)
    # 注释是按行插回去的。写文件之前把结果重新解析一遍，确认数据与不带注释时一字不差：
    # 注释只能是注释，任何情况下都不能改动数据。带行尾注释的方案对不上时退到只回填
    # 整行注释；仍然对不上就不写文件。
    text = body
    if blocks:
        expected = yaml.safe_dump(yaml.safe_load(body), **dump)
        for candidate in (blocks, [b for b in blocks if b["kind"] != "inline"]):
            text = _reinject_comments(body, candidate)
            try:
                same = yaml.safe_dump(yaml.safe_load(text), **dump) == expected
            except yaml.YAMLError:
                same = False
            if same:
                break
        else:
            raise core.InjectorError("把注释放回站点声明后内容对不上，为避免写坏文件已停止保存。"
                                     "请把 custom_models.yaml 里最近手写的注释挪到单独一行后再试。")
    if not blocks:
        # 全新文件（或原文件一条注释都没有）：给个最小说明头
        text = ("# 站点自定义模型声明（由图形界面生成，不用手改）" + chr(10)
                + "# 要改请打开 CPA 配置生成器，在「站点模型」页里改。"
                + chr(10) + chr(10) + text)
    _write_text_with_backup(path, text)


def _anchor_keys(stripped):
    """
    一行的候选锚点键，最具体的在前。

    第二级「键名」对行首不是 `-` 的键开放（`key: value` 或单独一行的 `key:`）。
    为什么需要它：`derive-fields: false` 被用户改成 true 后整行文本就失配了，
    而它前面那几行注释正是在解释这个键 —— 那才是最该保住的。
    后面没有值的键也算：原文件写成一行的 `models: [a, b]`、`sections: {}`，保存后
    变成单独一行的 `models:`、`sections:`，同样是整行文本失配、键名没变。
    `- name: X` 不参与：行首是 `-`，且它们靠出现序号区分，退到键名会全部撞车。
    例外是 `- host: X`：序号按站点分组计，一个站只有一条记录，不会撞车；而 host 在
    原文件里可以带引号（`- host: "a.example"`），保存后不带，整行文本对不上，
    没有这一级的话站点上方的说明会被挪到 sections 前面。
    """
    keys = [("exact", stripped)]
    m = re.match(r"^([A-Za-z_][\w.-]*):(\s|$)", stripped)
    if m:
        keys.append(("key", m.group(1) + ":"))
    elif re.match(r"^-\s+host:\s*\S", stripped):
        keys.append(("key", "- host:"))
    return keys


_HOST_LINE_RE = re.compile(r"^-\s+host:\s*(.*?)\s*$")


def _yaml_rows(lines):
    """
    哪些 `#` 是真正的注释、哪些行在多行字符串内部。

    返回 (注释 {行号: `#` 所在列}, 多行字符串的续行集合, 多行字符串的首行集合)。

    不能只看「去掉缩进后是不是以 # 开头」：多行的 note 里可以有以 # 开头的行，保存时
    写出的长字符串也可能恰好在 # 前面折行。把这种行当注释插回去，轻则每保存一次多出
    一行，重则改掉字符串的内容。所以以 YAML 的记号为准（core._yaml_comment_starts）。
    续行既不是注释也不能当锚点：在它前面插任何东西都是往字符串里写内容。

    文件解析不了时（只会出现在拿别的文件当注释模板的时候）退回按行首判断。
    """
    import yaml
    text = chr(10).join(lines) + chr(10)
    try:
        tokens = list(yaml.scan(text))
    except yaml.YAMLError:
        return ({row: len(line) - len(line.lstrip()) for row, line in enumerate(lines)
                 if line.lstrip().startswith("#")}, set(), set())
    offsets = [0]
    for line in lines:
        offsets.append(offsets[-1] + len(line) + 1)
    inner, first = set(), set()
    for token in tokens:
        if not isinstance(token, yaml.tokens.ScalarToken):
            continue
        begin, finish, row = token.start_mark.index, token.end_mark.index, token.start_mark.line
        if token.style in ("|", ">"):
            begin = text.find(chr(10), begin)      # `key: |` 这一行本身不属于字符串内容
        spanned = False
        for later in range(row + 1, len(lines)):
            at = offsets[later] + len(lines[later]) - len(lines[later].lstrip())
            if at >= finish:
                break
            if at > begin:
                inner.add(later)
                spanned = True
        if spanned:
            first.add(row)
    return core._yaml_comment_starts(lines), inner, first


def _line_scopes(lines):
    """
    每一行归哪个站、哪一段、哪个模型。返回 (归属 [(host, 段名, 模型名), ...],
    各站点记录的首行集合, 各模型条目的首行集合)；站点记录之外的归属是 ("", "", "")，
    站点记录里、各段之外是 (host, "", "")，段里、模型条目之外是 (host, 段名, "")。
    解析不了返回 None。

    按 YAML 解析出的记录边界来定，不看行的原文。原先按「- host: xxx」这一行的文本切：
    host 行带行尾注释时，原文件里的站名成了 "a.example  # 主站"，与重新生成的正文对不上，
    这个站的注释全部找不到挂点；host 不是记录的第一个键时，这条记录的行被算进上一个站，
    注释挂到别的站上。
    段名也算进归属：同一个站的两段各有一行 `mode: append` 时，改掉前一段的值，
    后一段那一行的序号不会跟着前移，注释不会串段。
    模型名也算进归属，道理相同：同一段里几个模型各有一行 `max-context-length: 400000`，
    只按段分组的话它们靠出现序号区分，删掉靠前的模型，后面每个模型的序号都前移一位，
    解释「这个模型为什么这样写」的注释就挪到了另一个模型上。按模型名分组后，
    删模型、调换模型顺序都不影响别的模型的注释。写成一行的 `models: [a, b]` 不细分。
    """
    import yaml
    try:
        root = yaml.compose(chr(10).join(lines) + chr(10))
    except yaml.YAMLError:
        return None
    scopes = [("", "", "")] * len(lines)
    records, entries = set(), set()
    if not isinstance(root, yaml.MappingNode):
        return scopes, records, entries

    def first_row(item, floor):
        """条目的首行。写成「-」单独一行、内容从下一行开始时，「-」那一行也属于这个条目。"""
        row = item.start_mark.line
        above = row - 1
        while above >= 0 and (not lines[above].strip() or lines[above].lstrip().startswith("#")):
            above -= 1
        if above > floor and lines[above].split("#")[0].strip() == "-":
            row = above
        return row

    def model_rows(body, stop):
        """段体里每个模型条目占哪些行：[(模型名, 首行, 末行的下一行)]。"""
        if not isinstance(body, yaml.MappingNode):
            return []
        for k, v in body.value:
            if getattr(k, "value", None) != "models":
                continue
            if not isinstance(v, yaml.SequenceNode) or v.flow_style or not v.value:
                return []
            begins = []
            for item in v.value:
                begins.append(first_row(item, begins[-1] if begins else k.start_mark.line))
            end = min(stop, max(v.end_mark.line, begins[-1] + 1))
            found = []
            for item, lo, hi in zip(v.value, begins, begins[1:] + [end]):
                name = ""
                if isinstance(item, yaml.ScalarNode):
                    name = str(item.value)
                elif isinstance(item, yaml.MappingNode):
                    for mk, mv in item.value:
                        if getattr(mk, "value", None) == "name" and isinstance(mv, yaml.ScalarNode):
                            name = str(mv.value)
                if name:
                    found.append((name, lo, min(hi, stop)))
            return found
        return []

    for key, value in root.value:
        if getattr(key, "value", None) != "sites" or not isinstance(value, yaml.SequenceNode) \
                or not value.value:
            continue
        starts = []
        for item in value.value:
            starts.append(first_row(item, starts[-1] if starts else -1))
        records.update(starts)
        last = min(len(lines), max(value.end_mark.line, starts[-1] + 1))
        for item, lo, hi in zip(value.value, starts, starts[1:] + [last]):
            host, sections = "", None
            if isinstance(item, yaml.MappingNode):
                for k, v in item.value:
                    if getattr(k, "value", None) == "host" and isinstance(v, yaml.ScalarNode):
                        host = str(v.value)
                    elif getattr(k, "value", None) == "sections" and isinstance(v, yaml.MappingNode):
                        sections = v
            for row in range(lo, min(hi, len(lines))):
                scopes[row] = (host, "", "")
            if not host or sections is None:
                continue
            names = [k for k, _v in sections.value]
            ends = [k.start_mark.line for k in names[1:]] + [min(sections.end_mark.line, hi)]
            for (k, body), stop in zip(sections.value, ends):
                stop = min(stop, len(lines))
                section = str(getattr(k, "value", ""))
                for row in range(k.start_mark.line, stop):
                    scopes[row] = (host, section, "")
                for model, begin, finish in model_rows(body, stop):
                    entries.add(begin)
                    for row in range(begin, finish):
                        scopes[row] = (host, section, model)
    return scopes, records, entries


def _scan_anchors(lines):
    """
    扫出所有「锚点行」，给每行算出它各级键的出现序号。

    返回 (锚点 {行号: [(键, 该键的出现序号), ...]}, 行信息)。
    行信息 = {"comments": 注释起始列, "inner": 多行字符串续行, "first": 多行字符串首行,
              "scopes": 每行的归属}。

    键 = (归属, 级别, 文本)。文本取的是去掉行尾注释之后的内容，所以 `update: true  # 说明`
    与重新生成的 `update: true` 是同一个锚点。

    **每一级都要独立计数**：exact 与 key 是两套命名空间，混用会错位。
    序号必须逐行推进（无论后面命中与否），否则同一个键第二次出现时
    会拿到第一次的序号，把注释块塞到错的位置。

    序号**按归属分组**计数（哪个站、哪一段、哪个模型，见 _line_scopes；第一条站点记录
    之前的行归属为空）。按全文件计数的话，某个站的 `update: true` 一取消勾选，后面所有站
    的同名行序号都前移一位，它们上面的说明注释就挂到了别的站上（独立审查在真实文件
    上复现：一个站的 403 警告挪到了另一个站）。
    """
    comments, inner, first = _yaml_rows(lines)
    parsed = _line_scopes(lines)
    by_text = parsed is None
    if by_text:
        # 解析不了的文件：退回按「- host:」行的文本切分站点。
        scopes, records, entries = [("", "", "")] * len(lines), set(), set()
    else:
        scopes, records, entries = parsed
    counters: dict[tuple, int] = {}
    out: dict[int, list] = {}
    scope = ("", "", "")
    for idx, line in enumerate(lines):
        if idx in inner:
            continue
        s = (line[:comments[idx]] if idx in comments else line).strip()
        if not s:
            continue
        if by_text:
            host_line = _HOST_LINE_RE.match(s)
            if host_line:
                scope = (host_line.group(1).strip().strip("'\""), "", "")
            scopes[idx] = scope
        keys = _anchor_keys(s)
        if idx in records and ("key", "- host:") not in keys:
            # 站点记录的首行不一定写成「- host: x」（host 可以不是第一个键，「-」也可以
            # 单独占一行），保存后一定是。记录上方的说明要跟到保存后的「- host:」行上。
            keys.append(("key", "- host:"))
        if idx in entries:
            # 模型条目的首行同理：只写名字的 `- gpt-x` 加了附加设置后变成 `- name: gpt-x`，
            # 整行文本对不上。归属里已经带着模型名，一个模型只有一个首行，不会撞车。
            keys.append(("key", "- name:"))
        entry = []
        for kind, text in keys:
            k = (scopes[idx], kind, text)
            o = counters.get(k, 0)
            counters[k] = o + 1
            entry.append((k, o))
        out[idx] = entry
    return out, {"comments": comments, "inner": inner, "first": first, "scopes": scopes}


def _load_comment_blocks(path):
    """
    读原文件，抽出全部注释和它们的挂点。返回一组字典，每个是一处注释：

      kind    "above"  整行注释块，挂在它后面第一条数据行（锚点）上方
              "inline" 行尾注释，挂在它所在的那一行后面
              "head"   整份文件只有注释、没有任何数据时的那一整块，放在正文最前面
              "tail"   最后一条数据行之后的注释块，放在正文最后面
      keys    锚点行的全部候选键 [(键, 出现序号), ...] —— 同一处注释登记到全部候选键上，
              查找时退到「键名」级也能命中（`derive-fields: false` 被改成 true 的情形）
      indent  锚点行在原文件里的缩进（回填时按缩进差平移）
      lines   注释的原文
      scope   锚点行的归属（哪个站、哪一段、哪个模型）

    整行注释块 = 两条数据行之间那一段里，从第一行注释起到下一条数据行之前的全部行，
    连同它前面的空行。块里的空行（文件头分成几段、注释与数据之间隔一个空行）原样保留：
    原先遇到空行就把块截断，被截在前面的那一段找不到锚点，保存即丢。
    没有注释、只有空行的间隔不保留。
    """
    try:
        lines = _text_lines(path)
    except (OSError, UnicodeDecodeError):
        return []
    if not lines:
        return []
    anchors, info = _scan_anchors(lines)
    comments, inner, scopes = info["comments"], info["inner"], info["scopes"]

    def is_note(row):
        return row in comments and lines[row].lstrip().startswith("#")

    def is_gap(row):
        return is_note(row) or (not lines[row].strip() and row not in inner)

    def trimmed(block):
        while block and not block[0].strip():
            block = block[1:]
        while block and not block[-1].strip():
            block = block[:-1]
        return block

    out = []
    n = len(lines)
    has_data = any(not is_gap(row) for row in range(n))
    i = 0
    while i < n:
        if not is_gap(i):
            if i in comments:                      # 数据行后面跟着的行尾注释
                col = comments[i]
                code = lines[i][:col].rstrip()
                out.append({"kind": "inline", "keys": anchors.get(i, []), "scope": scopes[i],
                            "indent": len(lines[i]) - len(lines[i].lstrip()),
                            "lines": [lines[i][col:].rstrip()], "gap": lines[i][len(code):col]})
            i += 1
            continue
        j = i
        while j < n and is_gap(j):
            j += 1
        block = lines[i:j]
        if any(is_note(row) for row in range(i, j)):
            if not has_data:
                out.append({"kind": "head", "keys": [], "scope": ("", "", ""), "indent": 0,
                            "lines": trimmed(block)})
            elif j >= n:
                while block and not block[-1].strip():
                    block = block[:-1]
                out.append({"kind": "tail", "keys": [], "scope": ("", "", ""), "indent": 0, "lines": block})
            else:
                if i == 0:
                    while block and not block[0].strip():
                        block = block[1:]
                out.append({"kind": "above", "keys": anchors.get(j, []), "scope": scopes[j],
                            "indent": len(lines[j]) - len(lines[j].lstrip()), "lines": block,
                            "top": i == 0})
        i = j
    return out


def _reinject_comments(body, blocks):
    """把注释按锚点吐回新产出里，并按缩进差平移。

    每处注释只写一次：先按整行文本对锚点，再按键名对。锚点行已经不在了的注释
    （例如取消勾选后 `update: true` 那一行消失）不丢：改挂到同一个站的 `sections:`
    行前面；站点前面那一段的挂到 `sites:` 行前面；文件开头的那一块仍放在文件开头。
    整个站都删掉了，它的注释才随之消失。
    模型条目里的注释按模型名对位。模型已经不在这一段里了（删掉或改名），它的注释改成
    这一段的整行注释，放在本段 `models:` 行前面 —— 留在原段里还看得出说的是哪一段，
    绝不挂到别的模型上：那样读起来就成了在说另一个模型。
    行尾注释同理：原来那一行还在就接在行尾；不在了，或者那一行现在是一个跨行的字符串
    （接在后面会被写进字符串里），就改成整行注释按上面的规则安置。
    """
    if not blocks:
        return body
    body_lines = body.splitlines()
    anchors, info = _scan_anchors(body_lines)
    unsafe_tail = info["inner"] | info["first"]

    used: set[int] = set()
    placed: dict[int, dict] = {}
    trailing: dict[int, dict] = {}
    for kind, slot in (("above", placed), ("inline", trailing)):
        want: dict[tuple, dict] = {}
        for block in blocks:
            if block["kind"] == kind:
                for key in block["keys"]:
                    want.setdefault(key, block)
        for level in ("exact", "key"):          # 最具体的先对
            for idx in range(len(body_lines)):
                if idx in slot or (kind == "inline" and idx in unsafe_tail):
                    continue
                for key, o in anchors.get(idx, ()):
                    if key[1] != level:
                        continue
                    got = want.get((key, o))
                    if got is not None and id(got) not in used:
                        slot[idx] = got
                        used.add(id(got))
                        break

    fallback: dict[tuple, int] = {}
    headers: set[tuple] = set()
    direct: dict[tuple, int] = {}
    for idx in sorted(anchors):
        indent = len(body_lines[idx]) - len(body_lines[idx].lstrip())
        for key, o in anchors[idx]:
            host, section, model = key[0]
            if key[1] != "exact" or model:
                continue
            if not section:
                if o == 0 and key[2] in ("sections:", "sections: {}", "sites:", "sites: []"):
                    fallback.setdefault((host, "", key[2].split(":")[0]), idx)
            elif (host, section) not in headers:
                headers.add((host, section))        # 段的第一行是段名本身
            else:
                # 第二行起是段的直属键；只认直属的那个 models，不认更深一层里的同名键。
                direct.setdefault((host, section), indent)
                if indent == direct[(host, section)] and key[2] in ("models:", "models: []"):
                    fallback.setdefault((host, section, "models"), idx)
    orphaned: dict[int, list] = {}
    leading: list[str] = []
    for block in blocks:
        if block["kind"] not in ("above", "inline") or id(block) in used:
            continue
        if block.get("top"):
            leading.extend(block["lines"])
            continue
        host, section, model = block["scope"]
        target = fallback.get((host, section, "models")) if model else None
        if target is None:
            target = fallback.get((host, "", "sections")) if host else fallback.get(("", "", "sites"))
        if target is None:
            continue
        if block["kind"] == "inline":
            lines = [" " * block["indent"] + block["lines"][0]]
        else:
            lines = list(block["lines"])
            while lines and not lines[0].strip():
                lines.pop(0)
            while lines and not lines[-1].strip():
                lines.pop()
        orphaned.setdefault(target, []).append((block["indent"], lines))

    out: list[str] = []
    for block in blocks:
        if block["kind"] == "head":
            out.extend(block["lines"])
    out.extend(leading)
    for idx, line in enumerate(body_lines):
        new_indent = len(line) - len(line.lstrip())
        above = orphaned.get(idx, [])
        if idx in placed:
            above = above + [(placed[idx]["indent"], placed[idx]["lines"])]
        for old_indent, blk in above:
            d = new_indent - old_indent
            for b in blk:
                if not b.strip():
                    out.append("")
                elif d > 0:
                    out.append(" " * d + b)
                elif d < 0:
                    cut = min(-d, len(b) - len(b.lstrip()))
                    out.append(b[cut:])
                else:
                    out.append(b)
        if idx in trailing:
            line = line + trailing[idx]["gap"] + trailing[idx]["lines"][0]
        out.append(line)
    for block in blocks:
        if block["kind"] == "tail":
            out.extend(block["lines"])
    return chr(10).join(out) + chr(10)


def load_config_hosts(path):
    """
    从现有 config.yaml 里读出「每个上游主机在该段有哪些模型、什么属性」。
    用于图形界面：选中某个站时，把它现有的内容**直接显示出来**让你就地改，
    而不是先让你点一个「导入」按钮（那一步是多余的门槛）。

    返回 {host: {section: {"models": [名字], "props": {字段: 值}}}}
    """
    if not os.path.isfile(path):
        return {}
    try:
        import yaml
        with open(path, "r", encoding="utf-8") as fh:
            doc = yaml.safe_load(fh) or {}
    except Exception:  # noqa: BLE001
        return {}
    if not isinstance(doc, dict):
        return {}

    def host_of(u):
        s = str(u or "").strip().strip('"').strip("'")
        s = s.split("://")[-1]
        return s.split("/")[0].strip().lower()

    # 这些属性从 config.yaml 读出来给界面显示，让用户看到"现在是什么"
    PROP_KEYS = ("priority", "weight", "proxy-url", "excluded-models",
                 "disable-cooling", "request-retry", "websockets", "alpha-search",
                 "disable-codex-cloaking", "rebuild-mid-system-message",
                 "native-tool-search", "experimental-cch-signing")

    def props_of(entry):
        out = {}
        for k in PROP_KEYS:
            if k in entry and entry[k] not in (None, "", [], {}):
                out[k] = entry[k]
        return out

    snap: dict[str, dict[str, dict]] = {}

    def put(h, sec, entry):
        models = [m.get("name") for m in (entry.get("models") or [])
                  if isinstance(m, dict) and m.get("name")]
        bucket = snap.setdefault(h, {}).setdefault(
            sec, {"models": [], "props": {}, "entries": []})
        for n in models:
            if n not in bucket["models"]:
                bucket["models"].append(n)
        # 同站多条时取第一条的属性（同站同档是不变式，取值必然一致）
        if not bucket["props"]:
            bucket["props"] = props_of(entry)
        # 逐条记录：配置里的每个条目本身就是一把账号（有密钥、有属性），
        # 界面上要能把它们一个个列出来，而不是只给一行汇总。
        # 注意 openai 段结构不同：Key 内嵌在 api-key-entries 数组里，
        # 一个站点条目含多把 Key —— 要展开成多条，否则那把 Key 取不到。
        keys = []
        if entry.get("api-key"):
            keys.append(str(entry["api-key"]))
        for ke in (entry.get("api-key-entries") or []):
            if isinstance(ke, dict) and ke.get("api-key"):
                keys.append(str(ke["api-key"]))
        if not keys:
            keys = [""]
        for k in keys:
            bucket["entries"].append({
                "section": sec,
                "base_url": entry.get("base-url", ""),
                "key": k,
                "priority": entry.get("priority"),
                "weight": entry.get("weight"),
                "prefix": entry.get("prefix") or "",
                "proxy_url": entry.get("proxy-url") or "",
                "models": models,
            })

    # Official CLIProxyAPI V8 keeps API-key providers in api-keys.<family>
    # groups.  Reading that layout here feeds the same host/model/property
    # snapshot used by the account/site tabs, the generation preview and the
    # read-only health check.  The generator itself still performs the strict
    # versioned conversion; this is display data, never a write path.
    api_keys = doc.get("api-keys")
    if isinstance(api_keys, dict):
        for provider, groups in api_keys.items():
            section = _V8_PROVIDER_SECTIONS.get(str(provider))
            if section is None or not isinstance(groups, list):
                continue
            for group in groups:
                if not isinstance(group, dict):
                    continue
                keys = group.get("keys")
                if not isinstance(keys, list):
                    continue
                host = host_of(group.get("base-url"))
                if not host:
                    continue
                if provider == "openai-compatibility":
                    for key in keys:
                        if not isinstance(key, dict):
                            continue
                        entry = copy.deepcopy(group)
                        entry.pop("keys", None)
                        entry["api-key-entries"] = [copy.deepcopy(key)]
                        put(host, section, entry)
                    continue
                shared = copy.deepcopy(group)
                shared.pop("keys", None)
                shared.pop("name", None)
                for key in keys:
                    if not isinstance(key, dict):
                        continue
                    entry = copy.deepcopy(shared)
                    for field, value in key.items():
                        if value is not None:
                            entry[field] = copy.deepcopy(value)
                    if "api-key" not in entry and "api_key" in entry:
                        entry["api-key"] = entry.pop("api_key")
                    put(host, section, entry)

    for sec in core.FLAT_KEY_SECTIONS:
        for e in (doc.get(sec) or []):
            if not isinstance(e, dict):
                continue
            h = host_of(e.get("base-url"))
            if h:
                put(h, sec, e)
    for s in (doc.get("openai-compatibility") or []):
        if not isinstance(s, dict):
            continue
        h = host_of(s.get("base-url"))
        if h:
            put(h, "openai-compatibility", s)
    return snap


def config_models_for(snapshot, host, section):
    """从快照里取某站某段的现有模型名列表。"""
    return list(((snapshot or {}).get(host) or {}).get(section, {}).get("models") or [])


def config_props_for(snapshot, host, section):
    """从快照里取某站某段的现有属性。"""
    return dict(((snapshot or {}).get(host) or {}).get(section, {}).get("props") or {})


def config_entries_for(snapshot, host):
    """
    从快照里取某站的全部配置条目（每个条目 = 一把账号）。

    配置里的一把 Key 就是一个条目，带自己的优先级/权重/前缀/代理。
    界面要把它们逐个列出来 —— 只给「该站有 N 个模型」这种汇总，
    用户看不到到底有哪些账号、各自什么属性。
    """
    out = []
    for sec in ("claude-api-key", "codex-api-key", "gemini-api-key",
                "openai-compatibility"):
        for e in (((snapshot or {}).get(host) or {}).get(sec, {}).get("entries") or []):
            out.append(e)
    return out


def _cfg_row_detail(e):
    """配置账号行的第三列文字：优先级 + 权重 + 模型数，缺的就不写。"""
    txt = f"priority={e.get('priority')}"
    if e.get("weight") is not None:
        txt += f" weight={e['weight']}"
    if e.get("models"):
        txt += f" {len(e['models'])} 个模型"
    return txt


def mask_key(key):
    """密钥打码显示：保留前 6 后 6，中间省略。"""
    if len(key) <= 16:
        return key[:4] + "…" if len(key) > 6 else "…"
    return key[:6] + "…" + key[-6:]


# ---------------------------------------------------------------------------
# 对话框：编辑一个账号
# ---------------------------------------------------------------------------

class AccountDialog(tk.Toplevel):
    def __init__(self, master, row=None, preset_url=None, lock_url=False):
        super().__init__(master)
        self.title("编辑账号" if row else "添加账号")
        self.result = None
        self.transient(master)
        self.grab_set()
        # 刻意**不**锁定尺寸：fit_dialog 会按内容算，但高 DPI 或系统大字体下
        # 可能算得不够；锁死的话用户连手动拉大都做不到，内容就彻底拿不到。
        self.resizable(True, True)

        row = row or {"url": "", "key": "", "types": []}
        if preset_url and not row.get("url"):
            row = {**row, "url": preset_url}
        frm = ttk.Frame(self, padding=16)
        frm.pack(fill="both", expand=True)

        ttk.Label(frm, text="上游地址", font=FONT).grid(row=0, column=0, sticky="w", pady=(0, 4))
        self.url_var = tk.StringVar(value=row["url"])
        url_entry = ttk.Entry(frm, textvariable=self.url_var, width=48, font=FONT)
        url_entry.grid(row=1, column=0, columnspan=2, sticky="we", pady=(0, 12))
        if lock_url:
            # 从某个站点的「添加账号」进来：地址已定，别让用户改错站
            url_entry.configure(state="readonly")
            ttk.Label(frm, text="已锁定为该站点（新增的账号会并入这个上游）",
                      font=FONT_SMALL, foreground="#666").grid(
                row=1, column=0, sticky="w", pady=(24, 0))
        else:
            ttk.Label(frm, text="例如 https://agentrouter.org", font=FONT_SMALL,
                      foreground="#666").grid(row=1, column=0, sticky="w", pady=(24, 0))

        ttk.Label(frm, text="API 密钥", font=FONT).grid(row=2, column=0, sticky="w", pady=(0, 4))
        self.key_var = tk.StringVar(value=row["key"])
        ent = ttk.Entry(frm, textvariable=self.key_var, width=48, font=FONT)
        ent.grid(row=3, column=0, columnspan=2, sticky="we", pady=(0, 12))

        ttk.Label(frm, text="类型（可多选）", font=FONT).grid(row=4, column=0, sticky="w", pady=(0, 4))
        tbox = ttk.Frame(frm)
        tbox.grid(row=5, column=0, columnspan=2, sticky="w", pady=(0, 16))
        self.type_vars = {}
        for i, (val, label) in enumerate(TYPE_CHOICES):
            v = tk.BooleanVar(value=val in row["types"])
            self.type_vars[val] = v
            ttk.Checkbutton(tbox, text=label, variable=v).grid(row=0, column=i, padx=(0, 12))

        btns = ttk.Frame(frm)
        btns.grid(row=6, column=0, columnspan=2, sticky="e")
        ttk.Button(btns, text="取消", command=self.destroy).pack(side="right", padx=(8, 0))
        ttk.Button(btns, text="确定", command=self._ok).pack(side="right")

        ent.focus_set()
        self.bind("<Return>", lambda e: self._ok())
        self.bind("<Escape>", lambda e: self.destroy())
        self.update_idletasks()
        self._center(master)
        fit_dialog(self, min_w=520)

        fit_dialog(self, min_w=560)
    def _center(self, master):
        self.update_idletasks()
        x = master.winfo_rootx() + (master.winfo_width() - self.winfo_width()) // 2
        y = master.winfo_rooty() + (master.winfo_height() - self.winfo_height()) // 3
        self.geometry(f"+{max(0, x)}+{max(0, y)}")

    def _ok(self):
        url = self.url_var.get().strip()
        key = self.key_var.get().strip()
        types = [t for t, v in self.type_vars.items() if v.get()]
        if not url:
            messagebox.showwarning("缺少内容", "请填上游地址。", parent=self)
            return
        if not key:
            messagebox.showwarning("缺少内容", "请填 API 密钥。", parent=self)
            return
        if not types:
            messagebox.showwarning("缺少内容", "至少勾选一个类型。", parent=self)
            return
        # 地址在这里就按生成器的口径查。不查的话它照样写进账号表，下次启动整张表读取失败，
        # 而出错的那一行在界面里已经打不开、改不了了。
        problem = account_url_problem(url, types)
        if problem:
            messagebox.showwarning(
                "上游地址不能用",
                problem + chr(10) + chr(10)
                + "请写成 https://主机名 或 https://主机名:端口/路径 的样子，"
                  "例如 https://agentrouter.org、https://example.com:8443/v1。"
                  "地址里不能有空格、问号后面的参数，端口必须是数字。",
                parent=self)
            return
        self.result = {"url": url, "key": key, "types": types}
        self.destroy()


# ---------------------------------------------------------------------------
# 对话框：编辑一个模型的详细设置
# ---------------------------------------------------------------------------

class ModelDialog(tk.Toplevel):
    """模型的高级设置。默认全空即可，多数情况不用动。"""

    def __init__(self, master, section, model=None):
        super().__init__(master)
        model = model or {"name": ""}
        self._original_model = copy.deepcopy(model)
        self.title("模型设置")
        self.result = None
        self.transient(master)
        self.grab_set()
        # 刻意**不**锁定尺寸：fit_dialog 会按内容算，但高 DPI 或系统大字体下
        # 可能算得不够；锁死的话用户连手动拉大都做不到，内容就彻底拿不到。
        self.resizable(True, True)

        frm = ttk.Frame(self, padding=16)
        frm.pack(fill="both", expand=True)

        r = 0
        ttk.Label(frm, text="模型名称", font=FONT).grid(row=r, column=0, sticky="w")
        self.name_var = tk.StringVar(value=model.get("name", ""))
        ttk.Entry(frm, textvariable=self.name_var, width=42, font=FONT).grid(
            row=r, column=1, sticky="we", pady=(0, 4))
        ttk.Label(frm, text="上游真实的模型名，例如 claude-opus-5-5", font=FONT_SMALL,
                  foreground="#666").grid(row=r + 1, column=1, sticky="w", pady=(0, 10))
        r += 2

        ttk.Label(frm, text="显示名称", font=FONT).grid(row=r, column=0, sticky="w")
        self.disp_var = tk.StringVar(value=model.get("display-name", "") or "")
        ttk.Entry(frm, textvariable=self.disp_var, width=42, font=FONT).grid(
            row=r, column=1, sticky="we", pady=(0, 4))
        ttk.Label(frm, text="只是界面上好看，留空就用模型名", font=FONT_SMALL,
                  foreground="#666").grid(row=r + 1, column=1, sticky="w", pady=(0, 10))
        r += 2

        ttk.Label(frm, text="上下文长度", font=FONT).grid(row=r, column=0, sticky="w")
        self.ctx_var = tk.StringVar(value=str(model.get("max-context-length", "") or ""))
        ttk.Entry(frm, textvariable=self.ctx_var, width=42, font=FONT).grid(
            row=r, column=1, sticky="we", pady=(0, 4))
        ttk.Label(frm, text="填数字，例如 1000000。留空会自动推算（需在生成页开启自动推算）",
                  font=FONT_SMALL, foreground="#666").grid(row=r + 1, column=1, sticky="w", pady=(0, 10))
        r += 2

        ttk.Label(frm, text="参照模型", font=FONT).grid(row=r, column=0, sticky="w")
        self.ref_var = tk.StringVar(value=model.get("ref", "") or "")
        ttk.Entry(frm, textvariable=self.ref_var, width=42, font=FONT).grid(
            row=r, column=1, sticky="we", pady=(0, 4))
        ttk.Label(frm, text="自动推算上下文长度时参照的官方模型，例如 gpt-6-astra。一般留空",
                  font=FONT_SMALL, foreground="#666").grid(row=r + 1, column=1, sticky="w", pady=(0, 10))
        r += 2

        ttk.Label(frm, text="思考档位", font=FONT).grid(row=r, column=0, sticky="w")
        lv = ""
        th = model.get("thinking")
        if isinstance(th, dict) and th.get("levels"):
            lv = ",".join(str(x) for x in th["levels"])
        self.think_var = tk.StringVar(value=lv)
        ttk.Entry(frm, textvariable=self.think_var, width=42, font=FONT).grid(
            row=r, column=1, sticky="we", pady=(0, 4))
        ttk.Label(frm, text="逗号分隔，例如 low,medium,high。留空表示不声明",
                  font=FONT_SMALL, foreground="#666").grid(row=r + 1, column=1, sticky="w", pady=(0, 10))
        r += 2

        opt = ttk.Frame(frm)
        opt.grid(row=r, column=1, sticky="w", pady=(0, 12))
        self.compat_var = tk.BooleanVar(value=bool(model.get("is-compat")))
        ttk.Checkbutton(opt, text="兼容模式（第三方代理模型建议勾选）",
                        variable=self.compat_var).pack(anchor="w")
        self.fmap_var = tk.BooleanVar(value=bool(model.get("force-mapping")))
        ttk.Checkbutton(opt, text="强制映射（一般不用勾）",
                        variable=self.fmap_var).pack(anchor="w")
        self.required_var = tk.BooleanVar(value=model.get("required") is True)
        ttk.Checkbutton(opt, text="必须保留（忽略新旧分档，仍校验类型与低档限制）",
                        variable=self.required_var).pack(anchor="w")

        # 段专属字段：只有对应段才显示，避免写错段被 CPA 静默忽略
        self.extra_vars = {}
        if section == "codex-api-key":
            v = tk.BooleanVar(value=bool(model.get("support-configuration-update")))
            self.extra_vars["support-configuration-update"] = v
            ttk.Checkbutton(opt, text="允许轮内调参（Codex 专用）",
                            variable=v).pack(anchor="w")
        if section == "openai-compatibility":
            v = tk.BooleanVar(value=bool(model.get("image")))
            self.extra_vars["image"] = v
            ttk.Checkbutton(opt, text="这是画图模型（OpenAI 专用）",
                            variable=v).pack(anchor="w")
            v = tk.BooleanVar(value=bool(model.get("use-max-completion-tokens")))
            self.extra_vars["use-max-completion-tokens"] = v
            ttk.Checkbutton(opt, text="用新式 max_completion_tokens（OpenAI 专用）",
                            variable=v).pack(anchor="w")
            mf = ttk.Frame(frm)
            mf.grid(row=r + 1, column=0, columnspan=2, sticky="we", pady=(0, 8))
            ttk.Label(mf, text="输入模态：", font=FONT).pack(side="left")
            mods = model.get("input-modalities") or []
            self.mod_var = tk.StringVar(value=",".join(str(x) for x in mods))
            ttk.Entry(mf, textvariable=self.mod_var, width=30, font=FONT).pack(side="left")
            ttk.Label(mf, text="逗号分隔，如 text,image。留空=不声明",
                      font=FONT_SMALL, foreground="#666").pack(side="left", padx=(6, 0))
            r += 1
        else:
            self.mod_var = None

        btns = ttk.Frame(frm)
        btns.grid(row=r + 1, column=0, columnspan=2, sticky="e")
        ttk.Button(btns, text="取消", command=self.destroy).pack(side="right", padx=(8, 0))
        ttk.Button(btns, text="确定", command=self._ok).pack(side="right")

        self.bind("<Return>", lambda e: self._ok())
        self.bind("<Escape>", lambda e: self.destroy())
        # 只调一次 fit_dialog —— 它自己会居中。原先还先调 _center 再调两次
        # fit_dialog（min_w 560 与 600），三者互相覆盖，结果取决于调用顺序。
        fit_dialog(self, min_w=600)

    def _center(self, master):
        self.update_idletasks()
        x = master.winfo_rootx() + (master.winfo_width() - self.winfo_width()) // 2
        y = master.winfo_rooty() + (master.winfo_height() - self.winfo_height()) // 3
        self.geometry(f"+{max(0, x)}+{max(0, y)}")

    def _ok(self):
        name = self.name_var.get().strip()
        if not name:
            messagebox.showwarning("缺少内容", "请填模型名称。", parent=self)
            return
        # 模型名、上下文长度、思考档位都按生成器的口径在这里查。生成器不接受的内容一旦
        # 进了界面数据，生成时才报错，那时文件已经写出，下次启动它成了生成器不接受的文件。
        try:
            core._validate_model_name(name, "模型名称")
        except core.InjectorError as exc:
            messagebox.showwarning(
                "模型名称不能用",
                str(exc) + chr(10) + chr(10)
                + "模型名要以字母或数字开头，后面只能用字母、数字和 . _ / - 这几个符号"
                  "（不能有空格、括号、冒号）。请照上游给出的模型名填写。",
                parent=self)
            return
        original = copy.deepcopy(getattr(self, "_original_model", {}))
        edited = {"display-name", "max-context-length", "ref", "is-compat", "force-mapping"}
        required_var = getattr(self, "required_var", None)
        if required_var is not None:
            edited.add("required")
        edited.update(self.extra_vars)
        if self.mod_var is not None:
            edited.add("input-modalities")
        out = {key: value for key, value in original.items() if key not in edited}
        out["name"] = name
        if self.disp_var.get().strip():
            out["display-name"] = self.disp_var.get().strip()
        if self.ctx_var.get().strip():
            try:
                out["max-context-length"] = int(self.ctx_var.get().strip())
            except ValueError:
                messagebox.showwarning("格式不对", "上下文长度要填数字。", parent=self)
                return
            if out["max-context-length"] <= 0:
                messagebox.showwarning("格式不对", "上下文长度要填大于 0 的数字；不想指定就留空。", parent=self)
                return
        if self.ref_var.get().strip():
            out["ref"] = self.ref_var.get().strip()
        lv = [x.strip() for x in self.think_var.get().split(",") if x.strip()]
        allowed = getattr(core, "THINKING_LEVELS_ALLOWED", None)
        refused = [x for x in lv if allowed and x.lower() not in allowed]
        if refused:
            messagebox.showwarning(
                "思考档位不能用",
                "这些档位生成器不接受：" + "、".join(refused) + chr(10) + chr(10)
                + "可以填的档位：" + " / ".join(sorted(allowed)) + "。多个用英文逗号分隔，不声明就留空。",
                parent=self)
            return
        if lv:
            thinking = copy.deepcopy(original.get("thinking") or {})
            thinking["levels"] = lv
            out["thinking"] = thinking
        elif isinstance(out.get("thinking"), dict):
            out["thinking"].pop("levels", None)
            if not out["thinking"] and original.get("thinking") != {}:
                out.pop("thinking")
        if self.compat_var.get() or "is-compat" in original:
            out["is-compat"] = bool(self.compat_var.get())
        if self.fmap_var.get() or "force-mapping" in original:
            out["force-mapping"] = bool(self.fmap_var.get())
        if required_var is not None and (required_var.get() or "required" in original):
            out["required"] = bool(required_var.get())
        for k, v in self.extra_vars.items():
            if v.get() or k in original:
                out[k] = bool(v.get())
        if self.mod_var is not None:
            mods = [x.strip() for x in self.mod_var.get().split(",") if x.strip()]
            if mods:
                out["input-modalities"] = mods
        self.result = out
        self.destroy()


# ---------------------------------------------------------------------------
# 页签 1：账号
# ---------------------------------------------------------------------------

class AccountTab(ttk.Frame):
    def __init__(self, master, app):
        super().__init__(master, padding=(14, 12, 14, 12))
        self.app = app
        self.rows = []
        self.group_by_site = tk.BooleanVar(value=True)

        ttk.Label(self, text="上游账号", style="Title.TLabel").pack(anchor="w")
        ttk.Label(self,
                  text="填你买来的中转站账号。每个账号勾选它能用于哪些类型。"
                       "双击某行可直接编辑。",
                  style="Muted.TLabel").pack(anchor="w", pady=(2, 10))

        body = ttk.Frame(self)
        body.pack(fill="both", expand=True)

        # 表格放进带边框的卡片里，视觉上成块
        table_card = ttk.Frame(body, style="Card.TFrame", padding=1)
        table_card.pack(side="left", fill="both", expand=True)

        cols = ("url", "key", "types")
        self.tree = ttk.Treeview(table_card, columns=cols, show="headings",
                                 height=18, selectmode="extended")
        self.tree.heading("url", text="上游地址")
        self.tree.heading("key", text="API 密钥")
        self.tree.heading("types", text="可用于")
        # stretch + minwidth：窄窗/高 DPI 时按比例收缩，而不是把右列推出可视区
        # （Treeview 只有纵向滚动条，被推出去就找不回来）
        self.tree.column("url", width=330, minwidth=180, anchor="w", stretch=True)
        self.tree.column("key", width=200, minwidth=110, anchor="w", stretch=True)
        self.tree.column("types", width=200, minwidth=110, anchor="w", stretch=True)
        # 斑马纹：靠 tag 给隔行换底色
        self.tree.tag_configure("odd", background=C_ROW_ALT)
        self.tree.tag_configure("grp", background=C_HEAD, foreground=C_ACCENT_DARK)
        self.tree.tag_configure("grpnew", background="#e6f4ea", foreground=C_OK)
        self.tree.tag_configure("grpother", background="#fdf6e3", foreground=C_WARN)
        # 配置里已存在、账号表没有的账号：灰色小字，与账号表行区分
        self.tree.tag_configure("cfg", foreground=C_MUTED)
        vs = ttk.Scrollbar(table_card, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=vs.set)
        self.tree.pack(side="left", fill="both", expand=True)
        vs.pack(side="left", fill="y")
        self.tree.bind("<Double-1>", lambda e: self.edit())
        self.tree.bind("<<TreeviewSelect>>", lambda e: self._on_sel())

        side = ttk.Frame(body)
        side.pack(side="left", fill="y", padx=(12, 0))

        ttk.Button(side, text="添加账号", command=self.add,
                   style="Accent.TButton").pack(fill="x", pady=(0, 6))
        ttk.Button(side, text="编辑", command=self.edit).pack(fill="x", pady=(0, 6))
        ttk.Button(side, text="删除", command=self.delete,
                   style="Danger.TButton").pack(fill="x", pady=(0, 14))
        # 这两个按钮只在选中「站点分组行」时出现（见 _set_group_actions）
        self._sel_group_host = None
        # 批量改属性：多选行后一次改完，省得一个站几十个账号逐个点。
        # 同站同段的属性本来就是共享的，所以去重后只需写很少几次。
        self.btn_batch_props = ttk.Button(side, text="批量改属性…",
                                         command=self.batch_edit_props)
        self.btn_batch_props.pack(fill="x", pady=(0, 6))
        self.btn_add_here = ttk.Button(side, text="为本站添加账号",
                                       command=self.add_here,
                                       style="Accent.TButton")
        self.btn_site_props = ttk.Button(side, text="改本站属性…",
                                         command=self.goto_site_props)
        ttk.Separator(side, orient="horizontal").pack(fill="x", pady=(0, 10))
        ttk.Button(side, text="批量粘贴", command=self.bulk).pack(fill="x", pady=(0, 4))
        ttk.Label(side, text="从别处复制多行\n粘进来，一次加完",
                  style="Muted.TLabel", justify="left").pack(anchor="w", pady=(0, 14))
        ttk.Separator(side, orient="horizontal").pack(fill="x", pady=(0, 10))
        ttk.Checkbutton(side, text="按站分组显示", variable=self.group_by_site,
                        command=self.refresh).pack(anchor="w")

        # 选中行的信息卡：一眼看清这个账号属于哪个站、能干什么
        self.info = ttk.LabelFrame(self, text="选中账号", padding=8)
        self.info.pack(fill="x", pady=(10, 0))
        self.info_lbl = ttk.Label(self.info, text="（点一行看详情；点站点标题可给该站加账号）",
                                  style="Muted.TLabel", justify="left")
        self.info_lbl.pack(anchor="w")

    def load(self, rows):
        self.rows = rows
        self.refresh()

    def _cfg_hosts(self):
        """现有 config.yaml 里的上游（含每段的模型数）。读不到就返回空。"""
        if getattr(self, "_cfg_snapshot", None) is None:
            try:
                self._cfg_snapshot = load_config_hosts(config_path())
            except Exception:  # noqa: BLE001
                self._cfg_snapshot = {}
        return self._cfg_snapshot

    def refresh(self):
        self.tree.delete(*self.tree.get_children())
        cfg = self._cfg_hosts()
        if self.group_by_site.get():
            # 按主机分组：同站密钥挨在一起，一眼看清每个站有几把
            groups = {}
            for i, r in enumerate(self.rows):
                h = r["url"].strip().split("://")[-1].split("/")[0].lower()
                groups.setdefault(h, []).append(i)
            n = 0
            for h in sorted(groups):
                idxs = groups[h]
                tset = sorted({t for i in idxs for t in self.rows[i]["types"]})
                # Config entries for a host that also has account-table rows were
                # previously hidden entirely.  That made a config with 5 keys look
                # like 1 key if the account table happened to contain one.  Show
                # every config entry that is not already represented by an account
                # row, using the same c::host::index ids as config-only hosts.
                cfg_entries = config_entries_for(cfg, h)
                account_keys = {self.rows[i]["key"] for i in idxs}
                seen_config_keys = set(account_keys)
                extra_entries = []
                for e in cfg_entries:
                    key = e.get("key")
                    if key and key not in seen_config_keys:
                        seen_config_keys.add(key)
                        extra_entries.append(e)
                tag = "grp" if h in cfg else "grpnew"
                self.tree.insert("", "end", iid=f"g::{h}", tags=(tag,),
                                 values=(f"【{h}】", f"{len(idxs) + len(extra_entries)} 个密钥",
                                         "、".join(TYPE_LABEL.get(t, t) for t in tset)))
                for i in idxs:
                    self._insert_row(i, n)
                    n += 1
                seen_rows = set(account_keys)
                for j, e in enumerate(cfg_entries):
                    key = e.get("key")
                    if key and key in seen_rows:
                        continue
                    if key:
                        seen_rows.add(key)
                    self.tree.insert(
                        "", "end", iid=f"c::{h}::{j}", tags=("cfg",),
                        values=("    " + dict(SECTION_ORDER).get(e["section"], e["section"]),
                                mask_key(e["key"]) if e["key"] else "（无密钥）",
                                _cfg_row_detail(e)))
            # 配置里有、但账号表里没有的上游：**逐个列出配置里的账号**，
            # 而不是只给一行汇总 —— 配置里每个条目就是一把账号，有密钥有属性，
            # 用户要能看到它们、并在这里直接改。
            extra = sorted(set(cfg) - set(groups))
            for h in extra:
                ents = config_entries_for(self._cfg_hosts(), h)
                by_sec: dict[str, int] = {}
                for e in ents:
                    by_sec[e["section"]] = by_sec.get(e["section"], 0) + 1
                desc = "、".join(
                    f"{dict(SECTION_ORDER).get(s, s)} {c}"
                    for s, c in sorted(by_sec.items())) or "—"
                self.tree.insert("", "end", iid=f"g::{h}", tags=("grpother",),
                                 values=(f"【{h}】",
                                         f"配置里 {len(ents)} 个账号（账号表无）",
                                         desc))
                for j, e in enumerate(ents):
                    self.tree.insert(
                        "", "end", iid=f"c::{h}::{j}", tags=("cfg",),
                        values=("    " + dict(SECTION_ORDER).get(e["section"], e["section"]),
                                mask_key(e["key"]) if e["key"] else "（无密钥）",
                                _cfg_row_detail(e)))
        else:
            for i in range(len(self.rows)):
                self._insert_row(i, i)
            for h in sorted(set(cfg) - {r["url"].strip().split("://")[-1].split("/")[0].lower()
                                        for r in self.rows}):
                ents = config_entries_for(cfg, h)
                self.tree.insert("", "end", iid=f"g::{h}", tags=("grpother",),
                                 values=(f"【{h}】", f"配置里 {len(ents)} 个账号（账号表无）", "—"))
                for j, e in enumerate(ents):
                    self.tree.insert(
                        "", "end", iid=f"c::{h}::{j}", tags=("cfg",),
                        values=("    " + dict(SECTION_ORDER).get(e["section"], e["section"]),
                                mask_key(e["key"]) if e["key"] else "（无密钥）",
                                _cfg_row_detail(e)))
        self.app.refresh_status()

    def _insert_row(self, i, zebra):
        r = self.rows[i]
        types = "、".join(TYPE_LABEL.get(t, t) for t in r["types"])
        tags = ("odd",) if zebra % 2 else ()
        self.tree.insert("", "end", iid=f"r::{i}", tags=tags,
                         values=("    " + r["url"], mask_key(r["key"]), types))

    def _cfg_entry(self, host, j):
        """按「站 + 序号」取配置里的某一条账号（与 refresh 里 c:: 行的编号一致）。"""
        ents = config_entries_for(self._cfg_hosts(), host)
        if 0 <= j < len(ents):
            return ents[j]
        return None

    def _on_sel(self):
        sel = self.tree.selection()
        if len(sel) > 1:
            self._show_multi(sel)
            return
        if not sel:
            self.info_lbl.configure(text="（点一行看详情）")
            self._set_group_actions(None)
            return
        if sel[0].startswith("g::"):
            # 选中站点分组行：显示这个站的概况，并给出「为本站加账号」「改站点属性」
            h = sel[0].split("::", 1)[1]
            self._set_group_actions(h)
            n = sum(1 for r in self.rows if self._host_of(r) == h)
            cfg = self._cfg_hosts().get(h) or {}
            if n:
                self.info_lbl.configure(
                    text=(f"站点 {h}    ·    账号表里有 {n} 把密钥\n"
                          "点「添加账号」加新密钥；点行内的具体账号可编辑")
                )
            else:
                desc = "、".join(
                    f"{dict(SECTION_ORDER).get(s, s)} {len(v.get('models') or [])} 个模型"
                    for s, v in cfg.items()) or "（配置里没有模型信息）"
                self.info_lbl.configure(
                    text=(f"站点 {h}    ·    账号表里没有它的账号\n"
                          f"现有配置：{desc}\n"
                          "要给它加密钥，点「为本站添加账号」；"
                          "要改它的优先级/权重等属性，去「站点模型」页选它。")
                )
            return
        if sel[0].startswith("c::"):
            # 配置里已存在的账号：属性可在这里就地改（走站点属性覆盖，
            # 因为同站同段所有条目共享一套优先级/权重，改一条即改全段）。
            _, h, js = sel[0].split("::")
            e = self._cfg_entry(h, int(js))
            self._set_group_actions(None)
            if e is None:
                self.info_lbl.configure(text="（这条配置账号已失效，请点左侧「刷新」）")
                return
            sec = dict(SECTION_ORDER).get(e["section"], e["section"])
            extra = [f"类型 {sec}"]
            if e.get("weight") is not None:
                extra.append(f"权重 {e['weight']}")
            if e.get("prefix"):
                extra.append(f"前缀 {e['prefix']}")
            if e.get("proxy_url"):
                extra.append(f"代理 {e['proxy_url']}")
            extra.append(f"自定义模型 {len(e.get('models') or [])} 个")
            self.info_lbl.configure(
                text=(f"配置里的账号    ·    {h}    ·    "
                      f"优先级 {e['priority']}\n"
                      + "    ".join(extra) + "\n"
                      f"密钥：{mask_key(e['key']) if e['key'] else '（无密钥）'}\n"
                      "点「编辑」改它的优先级/权重/前缀/代理等"
                      "（同站同段共享一套，改一条即改全段）。")
            )
            return
        self._set_group_actions(None)
        i = int(sel[0].split("::")[1])
        r = self.rows[i]
        h = self._host_of(r)
        same = sum(1 for x in self.rows if self._host_of(x) == h)
        cfg = self._cfg_hosts()
        in_cfg = "在现有配置中" if h in cfg else "新增站（现有配置里没有）"
        self.info_lbl.configure(
            text=(f"站点 {h}    ·    同站共 {same} 把密钥    ·    {in_cfg}\n"
                  f"可用于：" + "、".join(TYPE_LABEL.get(t, t) for t in r["types"])
                  + f"\n密钥：{mask_key(r['key'])}")
        )

    def _host_of(self, r):
        return r["url"].strip().split("://")[-1].split("/")[0].lower()

    def _set_group_actions(self, host):
        """选中站点分组行时，把「为本站添加账号」「改站点属性」按钮亮出来。"""
        self._sel_group_host = host
        if host:
            self.btn_add_here.configure(text=f"为 {host} 添加账号")
            self.btn_add_here.pack(fill="x", pady=(0, 6))
            self.btn_site_props.pack(fill="x", pady=(0, 6))
        else:
            self.btn_add_here.pack_forget()
            self.btn_site_props.pack_forget()

    def add_here(self):
        """为选中的站点添加账号：地址已锁，只需填密钥与类型。"""
        h = getattr(self, "_sel_group_host", None)
        if not h:
            return
        cfg = self._cfg_hosts().get(h) or {}
        # 类型给个合理默认：配置里有哪些段就预勾哪些
        default_types = []
        for sec, t in (("codex-api-key", "codex"), ("claude-api-key", "claude"),
                       ("gemini-api-key", "gemini"),
                       ("openai-compatibility", "openai")):
            if sec in cfg:
                default_types.append(t)
        d = AccountDialog(self.app, row={"url": "https://" + h, "key": "",
                                         "types": default_types},
                          preset_url="https://" + h, lock_url=True)
        self.app.wait_window(d)
        if d.result:
            self.rows.append(d.result)
            self.refresh()
            # 重新选中该组，方便连续加
            try:
                self.tree.selection_set(f"g::{h}")
            except tk.TclError:
                pass

    # ---- 批量改属性（多选）----

    def _targets_of(self, sel):
        """
        把选中的行折成 [(主机, 段)] 目标列表（去重、保序）。

        为什么要去重：同一站同段的属性本来就是共享的（CLIProxyAPI 的调度
        不变式 —— 同段同站所有条目必须同一套优先级/权重）。用户选 20 行，
        若都在 agentrouter.org 的 codex 段，实际只需写 1 次。
        """
        targets = []
        for iid in sel:
            if iid.startswith("r::"):
                i = int(iid.split("::")[1])
                r = self.rows[i]
                h = self._host_of(r)
                for t in r["types"]:
                    sec = core.TYPE_TO_SECTION.get(t)
                    if sec:
                        targets.append((h, sec))
            elif iid.startswith("c::"):
                _, h, js = iid.split("::")
                e = self._cfg_entry(h, int(js))
                if e:
                    targets.append((h, e["section"]))
            # g:: 分组行本身不代表某个段，跳过
        out = []
        for t in targets:
            if t not in out:
                out.append(t)
        return out

    def _show_multi(self, sel):
        """多选时显示批量概况。"""
        self._set_group_actions(None)
        tg = self._targets_of(sel)
        hosts = []
        for h, _s in tg:
            if h not in hosts:
                hosts.append(h)
        secs = []
        for _h, s in tg:
            if s not in secs:
                secs.append(s)
        self.info_lbl.configure(
            text=("已选中 %d 行    ·    %d 个站、%d 个段    ·    "
                  "去重后要写 %d 处属性" % (len(sel), len(hosts), len(secs), len(tg))
                  + chr(10) +
                  "点「批量改属性…」一次改完。"
                  "同站同段的账号本来就共享一套属性，所以只需写这么几次。")
        )

    def batch_edit_props(self):
        """
        批量改选中行的属性。字段是选中各段字段的并集，一次改完所有站/段。
        """
        sel = self.tree.selection()
        if not sel:
            messagebox.showinfo("提示", "先选中要改的行（可按住 Ctrl / Shift 多选）。",
                                parent=self)
            return
        tg = self._targets_of(sel)
        if not tg:
            messagebox.showinfo("提示",
                                "选中的行里没有可改属性的账号。"
                                "（分组标题行本身不代表某个类型，请连它的子行一起选。）",
                                parent=self)
            return

        hosts = []
        for h, _s in tg:
            if h not in hosts:
                hosts.append(h)
        secs = []
        for _h, s in tg:
            if s not in secs:
                secs.append(s)

        # 预填：取第一个目标现有的属性作为基线
        h0, s0 = tg[0]
        st = self.app.site_tab
        site = st._cur_for(h0)
        cur = dict((site or {}).get("sections", {}).get(s0, {}).get("props") or {})
        if not cur:
            cur = dict(config_props_for(self._cfg_hosts(), h0, s0) or {})

        d = PropertyDialog(self.app, secs, props=cur,
                           host="%d 个站 / %d 处" % (len(hosts), len(tg)), multi=True)
        self.app.wait_window(d)
        if d.result is None:
            return
        if not d.result:
            if not messagebox.askyesno(
                    "确认清空属性",
                    "你没有填任何字段。" + chr(10) + chr(10) +
                    "这会把这 %d 处的属性覆盖**全部清空**（回到 config.yaml 的现有值）。"
                    % len(tg) + chr(10) + chr(10) + "继续？", parent=self):
                return

        for h, s in tg:
            st.set_section_props(h, s, d.result)

        self._cfg_snapshot = None
        self.refresh()
        messagebox.showinfo(
            "已记录",
            "已为 %d 个站、%d 处属性写入设置。" % (len(hosts), len(tg)) + chr(10) +
            "同站同段的全部账号共享这套属性。" + chr(10) +
            "点「生成」时写入配置。", parent=self)

    def goto_site_props(self):
        """跳到「站点模型」页并选中该站，去改它的属性。"""
        h = getattr(self, "_sel_group_host", None)
        if not h:
            return
        st = self.app.site_tab
        self.app.nb.select(st)
        if h not in (st.combo["values"] or ()):
            st.combo["values"] = list(st.combo["values"]) + [h]
        st.host_var.set(h)
        st.refresh_sections()

    def _sel(self):
        """选中的账号表行号。分组行（g::）与配置账号行（c::）都不算可编辑行。"""
        sel = self.tree.selection()
        if not sel or not sel[0].startswith("r::"):
            return None
        return int(sel[0].split("::")[1])

    def add(self):
        d = AccountDialog(self.app)
        self.app.wait_window(d)
        if d.result:
            self.rows.append(d.result)
            self.refresh()

    def edit(self):
        sel = self.tree.selection()
        if len(sel) > 1:
            self.batch_edit_props()
            return
        if sel and sel[0].startswith("c::"):
            self._edit_cfg_row(sel[0])
            return
        i = self._sel()
        if i is None:
            messagebox.showinfo("提示", "先选中一行（不要选分组标题）。", parent=self)
            return
        d = AccountDialog(self.app, self.rows[i])
        self.app.wait_window(d)
        if d.result:
            self.rows[i] = d.result
            self.refresh()

    def _ask_scope(self, host, section, key):
        """问：改这一条密钥，还是该站该段全部条目。返回 "key" / "all" / None。"""
        label = dict(SECTION_ORDER).get(section, section)
        win = tk.Toplevel(self.app)
        win.title("改哪些")
        win.transient(self.app)
        win.grab_set()
        frm = ttk.Frame(win, padding=16)
        frm.pack(fill="both", expand=True)
        ttk.Label(frm, text="要改哪些条目？", style="Title.TLabel").pack(anchor="w")
        head = "站点：%s    类型：%s" % (host, label) + chr(10)
        head += "当前这条密钥：...%s" % (key[-6:] if key else "(无)")
        ttk.Label(frm, text=head, style="Muted.TLabel",
                  justify="left").pack(anchor="w", pady=(2, 10))

        box = tk.StringVar(value="key")
        ttk.Radiobutton(frm, value="key", variable=box,
                        text="只改这一条密钥（该站该段其他密钥不受影响）"
                        ).pack(anchor="w", pady=(0, 2))
        ttk.Label(frm, text="    CPA 侧 priority/weight/proxy-url 都是逐条目字段，"
                            "按 key 各自不同是合法的。",
                  style="Muted.TLabel").pack(anchor="w", pady=(0, 8))
        ttk.Radiobutton(frm, value="all", variable=box,
                        text="改该站该段的全部密钥（批量整体改）"
                        ).pack(anchor="w", pady=(0, 2))
        ttk.Label(frm, text="    同站同段通常属性一致，这样一次改完；"
                            "但会覆盖掉个别密钥的单独设置。",
                  style="Muted.TLabel").pack(anchor="w", pady=(0, 12))

        out = {"v": None}

        def ok():
            out["v"] = box.get()
            win.destroy()

        btns = ttk.Frame(frm)
        btns.pack(fill="x")
        ttk.Button(btns, text="取消", command=win.destroy).pack(side="right", padx=(8, 0))
        ttk.Button(btns, text="继续", command=ok,
                   style="Accent.TButton").pack(side="right")
        fit_dialog(win, min_w=520)
        self.app.wait_window(win)
        return out["v"]

    def _edit_cfg_row(self, iid):
        """
        编辑 config.yaml 里已有账号的属性。

        为什么改一条等于改全段：CLIProxyAPI 的调度不变式是「同段同站共享
        一套优先级/权重」，只改其中一条会破坏自检第 4 项，生成直接失败。
        所以这里走的是站点属性覆盖（custom_models.yaml 的 props），
        作用于该站该段的**全部**条目 —— 与「站点模型」页的「站点属性…」
        是同一个机制、同一份数据，两处改任一处结果一致。
        """
        _, h, js = iid.split("::")
        e = self._cfg_entry(h, int(js))
        if e is None:
            messagebox.showinfo("提示", "这条配置账号已失效，请点左侧「刷新」。",
                                parent=self)
            return
        sec = e["section"]
        key = e.get("key") or ""
        st = self.app.site_tab
        site = st._cur_for(h)
        secd = (site or {}).get("sections", {}).get(sec, {})
        seg_props = dict(secd.get("props") or {})
        key_props = dict(secd.get("key_props") or {})
        if not seg_props:
            seg_props = dict(config_props_for(self._cfg_hosts(), h, sec) or {})
        # 问范围：只改这一条密钥，还是该站该段全部条目。
        # 同站同段的账号常常属性一致，但要按 key 单独调也合法 ——
        # CPA 侧这些都是逐条目字段，不强制同站同档。
        scope = self._ask_scope(h, sec, key)
        if scope is None:
            return
        if scope == "key":
            cur = dict(seg_props)
            cur.update(key_props.get(key) or {})
            if sec == core.SECTION_OPENAI:
                cur = {name: value for name, value in cur.items() if name not in core.GENERATOR_PROPS}
            d = PropertyDialog(self.app, sec, props=cur,
                               host=h + " 的这一条密钥", probe_host=h,
                               key_entry=sec == core.SECTION_OPENAI)
            self.app.wait_window(d)
            if d.result is None:
                return
            st.set_key_props(h, sec, key, d.result)
            tail = key[-6:] if key else ""
            msg = ("已只为这一条密钥（...%s）单独设置，"
                   "同站其他密钥不受影响。点「生成」时写入配置。" % tail)
        else:
            d = PropertyDialog(self.app, sec, props=seg_props, host=h)
            self.app.wait_window(d)
            if d.result is None:
                return
            st.set_section_props(h, sec, d.result)
            msg = "已改该站该段的全部条目。点「生成」时写入配置。"
        # 配置快照要重读，否则界面还显示旧属性
        self._cfg_snapshot = None
        self.refresh()
        messagebox.showinfo("已记录", msg, parent=self)
    def delete(self):
        sel = self.tree.selection()
        if sel and sel[0].startswith("c::"):
            _, h, js = sel[0].split("::")
            e = self._cfg_entry(h, int(js))
            messagebox.showinfo(
                "提示",
                f"这条账号来自 config.yaml 本身（{h}）。\n\n"
                "要移除它，请在 config.yaml 里删掉对应条目后点左侧「刷新」；\n"
                "本工具不直接删源配置里的条目 —— 那属于改源文件，"
                "超出了「生成新配置」的范围。", parent=self)
            return
        i = self._sel()
        if i is None:
            messagebox.showinfo("提示", "先选中一行（不要选分组标题）。", parent=self)
            return
        if messagebox.askyesno("确认", f"删除这个账号？\n{self.rows[i]['url']}",
                               parent=self):
            del self.rows[i]
            self.refresh()

    def bulk(self):
        d = BulkPasteDialog(self.app)
        self.app.wait_window(d)
        if d.result:
            self.rows.extend(d.result)
            self.refresh()


class BulkPasteDialog(tk.Toplevel):
    """批量粘贴：每行 `地址,密钥[,类型...]`，类型留空则默认 codex,claude。"""

    def __init__(self, master):
        super().__init__(master)
        self.title("批量粘贴")
        self.result = None
        self.transient(master)
        self.grab_set()

        frm = ttk.Frame(self, padding=12)
        frm.pack(fill="both", expand=True)
        ttk.Label(frm, text="每行一个账号，格式：地址,密钥[,类型...]",
                  font=FONT).pack(anchor="w")
        ttk.Label(frm, text="类型留空则默认 codex,claude。类型可写 codex/claude/gemini/openai",
                  font=FONT_SMALL, foreground="#666").pack(anchor="w", pady=(2, 8))
        self.txt = tk.Text(frm, font=("Consolas", 10), height=16)
        self.txt.pack(fill="both", expand=True)
        self.txt.insert("1.0",
                        "https://agentrouter.org,sk-xxxx,codex,claude\n"
                        "https://anyrouter.top,sk-yyyy,codex,claude,gemini\n")

        btns = ttk.Frame(frm)
        btns.pack(fill="x", pady=(10, 0))
        ttk.Button(btns, text="取消", command=self.destroy).pack(side="right", padx=(8, 0))
        ttk.Button(btns, text="解析并添加", command=self._ok).pack(side="right")

        fit_dialog(self, min_w=640, shrink=(self.txt,))
    def _ok(self):
        rows = []
        refused = []
        known = set(core.TYPE_TO_SECTION) | set(getattr(core, "TYPE_ALIASES", ()))
        for number, line in enumerate(self.txt.get("1.0", "end").splitlines(), start=1):
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            parts = [p.strip() for p in s.split(",")]
            if len(parts) < 2 or not parts[0] or not parts[1]:
                continue
            types = [t.lower() for t in parts[2:] if t]
            if not types:
                types = ["codex", "claude"]
            # 类型和地址都按生成器的口径查：它不认的内容一旦写进账号表，下次启动整张表
            # 读取失败。不认识的类型只在它短的时候照抄出来 —— 列写串了的话，那一列是密钥。
            unknown = [t for t in types if t not in known]
            if unknown:
                refused.append("第 %d 行：不认识的类型 %s" % (
                    number, "、".join(t if len(t) < 12 else "（内容已隐去）" for t in unknown)))
                continue
            problem = account_url_problem(parts[0], types)
            if problem:
                refused.append("第 %d 行的上游地址有问题：%s" % (number, problem))
                continue
            rows.append({"url": parts[0], "key": parts[1], "types": types})
        if refused:
            # 有问题的行不悄悄跳过，也不带着问题收下：留在框里让使用者改，改好之前一行都不加。
            messagebox.showwarning(
                "有几行不能用",
                chr(10).join(refused[:10]) + (chr(10) + "……另有 %d 行" % (len(refused) - 10) if len(refused) > 10 else "")
                + chr(10) + chr(10)
                + "每行格式：地址,密钥[,类型...]。类型可写 codex / claude / gemini / openai；"
                  "地址写成 https://主机名 或 https://主机名:端口/路径。请改好后再点「解析并添加」。",
                parent=self)
            return
        if not rows:
            messagebox.showwarning("没解析到", "没识别出任何账号行。", parent=self)
            return
        self.result = rows
        self.destroy()


# ---------------------------------------------------------------------------
# 页签 2：站点模型
# ---------------------------------------------------------------------------

class SiteTab(ttk.Frame):
    def __init__(self, master, app):
        super().__init__(master, padding=(14, 12, 14, 12))
        self.app = app
        self.sites = []

        ttk.Label(self, text="站点自定义模型", style="Title.TLabel").pack(anchor="w")
        ttk.Label(self,
                  text="有些中转站提供官方目录里没有的模型（站方自己起的名字）。"
                       "下拉框列出了你配置里的全部上游，选一个就能改。",
                  style="Muted.TLabel").pack(anchor="w", pady=(2, 10))

        bar = ttk.Frame(self)
        bar.pack(fill="x", pady=(0, 8))
        ttk.Label(bar, text="站点：", font=FONT).pack(side="left")
        self.host_var = tk.StringVar()
        self.combo = ttk.Combobox(bar, textvariable=self.host_var, width=32,
                                  state="readonly")
        self.combo.pack(side="left", padx=(0, 8))
        self.combo.bind("<<ComboboxSelected>>", lambda e: self.refresh_sections())
        ttk.Button(bar, text="新增站点", command=self.add_site).pack(side="left", padx=(0, 6))
        ttk.Button(bar, text="删除本站设置", command=self.del_site,
                   style="Danger.TButton").pack(side="left")
        self.src_lbl = ttk.Label(bar, text="", style="Muted.TLabel")
        self.src_lbl.pack(side="left", padx=(12, 0))

        # ---- 线上检测（默认开启）----
        # 唯一会真向上游发请求的功能，所以独立成区、默认关、
        # 禁探站明确置灰并说明原因。
        pline = ttk.LabelFrame(self, text="  线上检测（批量检测默认开启）  ",
                               padding=(12, 8))
        pline.pack(fill="x", pady=(0, 8))

        prow1 = ttk.Frame(pline)
        prow1.pack(fill="x")
        # 总开关：检测全部上游。用户要求「开启检测项时能对配置文件里所有上游
        # 除黑名单外、以及新增加的网址上游进行检测」。
        self.probe_all_var = tk.BooleanVar(value=True)
        self._batch_probe_confirmed = True
        self.probe_all_chk = ttk.Checkbutton(
            prow1, text="批量检测全部上游（默认开启，禁探名单内站点除外）",
            variable=self.probe_all_var, command=self._on_probe_all_toggle)
        self.probe_all_chk.pack(side="left")
        self.deny_btn = ttk.Button(prow1, text="管理黑名单…",
                                   command=self.manage_deny)
        self.deny_btn.pack(side="right")

        prow2 = ttk.Frame(pline)
        prow2.pack(fill="x", pady=(6, 0))
        self.probe_var = tk.BooleanVar(value=False)
        self.probe_chk = ttk.Checkbutton(
            prow2, text="历史单站检测偏好",
            variable=self.probe_var, command=self._on_probe_toggle)
        self.probe_chk.pack(side="left")
        self.probe_lbl = ttk.Label(prow2, text="", style="Muted.TLabel")
        self.probe_lbl.pack(side="left", padx=(10, 0))

        # 不检测、只按声明更新模型：写进声明文件的站级 update: true。
        # 服务器上下载回来的 config.yaml 里模型清单常常是旧的；勾上之后，一键生成
        # 不带任何站点参数也会把这个站的模型更新到声明的范围。
        prow3 = ttk.Frame(pline)
        prow3.pack(fill="x", pady=(6, 0))
        self.update_var = tk.BooleanVar(value=False)
        self.update_chk = ttk.Checkbutton(
            prow3, text="每次生成都按声明更新这个站的模型（不发检测请求）",
            variable=self.update_var, command=self._on_update_toggle)
        self.update_chk.pack(side="left")
        ttk.Label(prow3, text="没声明模型的类型按线上目录最新两段填写",
                  style="Muted.TLabel").pack(side="left", padx=(10, 0))

        # wraplength 必须有：禁探名单多几个站就会超出 LabelFrame 宽度，
        # Tk 不换行，右端被静默裁掉且没有横向滚动条
        # 初值取保守的 760：首帧还没触发 <Configure>，太大会溢出；
        # 之后由下面的 <Configure> 跟随容器实际宽度。
        self.deny_lbl = ttk.Label(pline, text="", style="Muted.TLabel",
                                  justify="left", wraplength=760)
        self.deny_lbl.pack(anchor="w", pady=(6, 0))
        # 名单里认不出的条目单独一行、用警示色：平时不占位置，有才显示（见 _refresh_deny_label）。
        self.deny_warn = ttk.Label(pline, text="", style="Muted.TLabel", foreground=C_WARN,
                                   justify="left", wraplength=760)
        pline.bind("<Configure>", self._on_probe_frame_resize)

        # 站点画像：选中站的关键事实一屏看完
        self.profile = ttk.LabelFrame(self, text="  站点画像  ", padding=(12, 8))
        self.profile.pack(fill="x", pady=(0, 8))
        # 同上：四段都有模型时「模型：…」一行可超 1000px，必须换行
        self.profile_lbl = ttk.Label(self.profile, text="", justify="left",
                                     style="Card.TLabel", wraplength=760)
        self.profile_lbl.pack(anchor="w")
        self.profile.bind("<Configure>",
                          lambda e: self.profile_lbl.configure(
                              wraplength=max(320, e.width - 40)))

        # 段块区必须可滚动。四个段块实测合计约 1800px，而这块可视高只有
        # 260-320px（1080x740 窗口）—— 原先是纯 Frame，后三段根本渲染不出来
        # 也滚不到，这是用户两次说「界面显示不全」的根因。
        body_wrap = ttk.Frame(self)
        body_wrap.pack(fill="both", expand=True)
        self._body_canvas = tk.Canvas(body_wrap, highlightthickness=0, bd=0,
                                      background=C_BG)
        body_vsb = ttk.Scrollbar(body_wrap, orient="vertical",
                                 command=self._body_canvas.yview)
        self._body_canvas.configure(yscrollcommand=body_vsb.set)
        body_vsb.pack(side="right", fill="y")
        self._body_canvas.pack(side="left", fill="both", expand=True)
        self.body = ttk.Frame(self._body_canvas)
        self._body_win = self._body_canvas.create_window(
            (0, 0), window=self.body, anchor="nw")

        def _body_cfg(_e=None):
            self._body_canvas.configure(
                scrollregion=self._body_canvas.bbox("all"))

        def _canvas_cfg(e):
            self._body_canvas.itemconfigure(self._body_win, width=e.width)

        def _wheel(e):
            self._body_canvas.yview_scroll(-1 if e.delta > 0 else 1, "units")

        self.body.bind("<Configure>", _body_cfg)
        self._body_canvas.bind("<Configure>", _canvas_cfg)
        # 滚轮只在指针进入时接管，离开就解绑 —— 否则会抢走别的窗口的滚动
        self._body_canvas.bind(
            "<Enter>", lambda _e: self._body_canvas.bind_all("<MouseWheel>", _wheel))
        self._body_canvas.bind(
            "<Leave>", lambda _e: self._body_canvas.unbind_all("<MouseWheel>"))

    def load(self, sites):
        self.sites = sites
        # 从现有 config.yaml 读一遍：哪些上游、每段有哪些模型。
        # 下拉框要列出「原有配置 + 账号表 + 已声明」的全部上游，
        # 否则用户只能改已声明过的站，改不了原有配置里的站。
        self.config_snapshot = load_config_hosts(config_path())
        self.refresh_hosts()

    def _all_hosts(self):
        """下拉框的全部候选：已声明 + 原有配置 + 账号表，去重排序。"""
        hosts = set(s["host"] for s in self.sites)
        hosts |= set(getattr(self, "config_snapshot", {}) or {})
        try:
            for r in self.app.account_tab.rows:
                h = r["url"].strip().split("://")[-1].split("/")[0].lower()
                if h:
                    hosts.add(h)
        except Exception:  # noqa: BLE001
            pass
        return sorted(h for h in hosts if h)

    def refresh_hosts(self):
        hosts = self._all_hosts()
        self.combo["values"] = hosts
        if hosts and self.host_var.get() not in hosts:
            self.host_var.set(hosts[0])
        elif not hosts:
            self.host_var.set("")
        self.refresh_sections()

    def _cur(self):
        """当前选中站的声明记录。不存在则就地建一条（不落盘，点生成才写）。"""
        h = self.host_var.get().strip()
        if not h:
            return None
        for s in self.sites:
            if s["host"] == h:
                return s
        return None

    # ---- 线上检测开关 ----

    def _on_probe_frame_resize(self, event):
        width = max(320, event.width - 40)
        self.deny_lbl.configure(wraplength=width)
        self.deny_warn.configure(wraplength=width)

    def _deny_unknown(self):
        """声明文件的自定义禁探名单里，认不出是哪个站的条目（原文）。"""
        return split_deny_entries((getattr(self.app, "sites_glob", None) or {}).get("probe-deny"))[1]

    def _probe_denied(self, host):
        """这个站现在是不是不能检测。返回 (是, 原因)。"""
        if not host:
            return True, "没有选中站点"
        if probe is not None:
            ok, why = probe.probe_allowed(host)
            if ok and self._deny_unknown():
                # 名单里有认不出的条目时，生成器整次不发检测请求。界面照这个口径显示：
                # 显示成「可以检测」的话，使用者勾上开关、点了生成，才发现一个站都没检测。
                return True, DENY_UNKNOWN_REASON
            return (not ok), why
        h = host.strip().lower()
        if h in PROBE_DENY:
            return True, "用户指定该站不允许检测探活（封号风险）"
        return False, ""

    def _refresh_deny_label(self):
        """黑名单摘要标签。内置与自定义分开列，用户能分清哪个能删。"""
        if probe is None:
            self.deny_lbl.configure(text="")
            self.deny_warn.pack_forget()
            return
        d = probe.deny_list()
        bi = "、".join(d["builtin"])
        ex = "、".join(d["extra"]) if d["extra"] else "（无）"
        self.deny_lbl.configure(
            text=(f"永久禁探（不可移除）：{bi}\n"
                  f"自定义禁探（可增删）：{ex}"))
        unknown = self._deny_unknown()
        if not unknown:
            self.deny_warn.configure(text="")
            self.deny_warn.pack_forget()
            return
        # 认不出的条目不在上面那一行里（它拦不住任何站），但必须看得见：它还在文件里，
        # 而且只要它在，生成时就一个站都不检测。
        shown = "、".join(unknown[:6]) + ("，另有 %d 行" % (len(unknown) - 6) if len(unknown) > 6 else "")
        self.deny_warn.configure(
            text="⚠ 名单里有 %d 行认不出、请改写：%s" % (len(unknown), shown) + chr(10)
                 + "这些行不是主机名或网址，拦不住任何站；改写之前，生成时不发任何检测请求（宁可不检测，也不漏拦）。"
                 + "点「管理黑名单…」把它们改成主机名（如 example.com，子域名自动包含）。")
        if not self.deny_warn.winfo_manager():
            self.deny_warn.pack(anchor="w", pady=(4, 0), after=self.deny_lbl)

    def _refresh_probe_ui(self):
        """
        按当前选中站刷新单站开关，并刷新总开关与黑名单摘要。
        禁探站置灰并说明原因；probe.py 缺失时整体置灰。
        """
        host = self.host_var.get().strip()
        self._refresh_deny_label()
        # 「按声明更新模型」与检测无关：禁探站、probe.py 缺失时也照常可用。
        current = self._cur()
        self.update_var.set(bool(current and current.get("update")))
        self.update_chk.configure(state="normal" if host else "disabled")
        if probe is None:
            self.probe_var.set(False)
            self._batch_probe_confirmed = False
            self.probe_chk.configure(state="disabled")
            self.probe_all_chk.configure(state="disabled")
            # 按钮也要禁 —— 原先只禁两个复选框，按钮还能点，点了只弹警告，
            # 与旁边的置灰状态不一致，用户以为黑名单仍可用
            self.deny_btn.configure(state="disabled")
            self.probe_lbl.configure(text="找不到 probe.py，线上检测不可用")
            return
        self.deny_btn.configure(state="normal")
        # 批量检测默认开启；批量与单站检测仍受禁探名单约束。
        self.probe_all_chk.configure(state="normal")
        self.probe_all_var.set(getattr(self, "_batch_probe_confirmed", False))
        denied, why = self._probe_denied(host)
        if denied:
            self.probe_var.set(False)
            self.probe_chk.configure(state="disabled")
            self.probe_lbl.configure(
                text=("【暂不能检测】" if why == DENY_UNKNOWN_REASON else "【永久禁探】") + why)
            return
        self.probe_chk.configure(state="normal")
        site = self._cur()
        self.probe_var.set(bool(site and site.get("probe")))
        self.probe_lbl.configure(
            text=("已保存偏好；普通生成不执行，请在生成页选择凭据读取目录"
                  if self.probe_var.get()
                  else "未保存偏好；读取目录请在生成页选择站点和一条启用凭据")
        )

    def _on_probe_all_toggle(self):
        """
        总开关：检测全部上游。默认启用，生成参数加入 --probe-all。
        用户关闭后再次开启时先确认检测范围。
        """
        want = bool(self.probe_all_var.get())
        self._batch_probe_confirmed = False
        if not want:
            self.app.sites_glob.pop("probe-all", None)
            self._refresh_probe_ui()
            self.app.refresh_status()
            return
        if probe is None:
            self.probe_all_var.set(False)
            messagebox.showwarning("不可用", "找不到 probe.py，线上检测不可用。",
                                   parent=self)
            return
        unknown = self._deny_unknown()
        if unknown:
            # 这时开启没有意义：生成器看到名单里有认不出的条目，整次不发检测请求。
            # 让它先被改写，而不是列一张「将检测这些站」的清单然后什么都不检测。
            self.probe_all_var.set(False)
            messagebox.showwarning(
                "暂不能开启",
                "自定义禁探名单里有认不出的条目：" + chr(10) + chr(10)
                + chr(10).join("  · " + item for item in unknown[:10]) + chr(10) + chr(10)
                + "名单不确定时，生成器不发任何检测请求。" + chr(10)
                + "请先点「管理黑名单…」把它们改写成主机名（不需要的删掉），再开启检测。",
                parent=self)
            return
        # 口径必须与 core 的全量分支一致：config.yaml 里的上游 + 账号表里的
        # 上游 + 声明里开了 probe 的站。原先用 _all_hosts()（含「已声明但既不在
        # config 也不在账号表、又没开 probe」的站），会多报将探测的站数。
        cfg_hosts = set(getattr(self, "config_snapshot", {}) or {})
        acc_hosts = set()
        try:
            for r in self.app.account_tab.rows:
                hh = r["url"].strip().split("://")[-1].split("/")[0].lower()
                if hh:
                    acc_hosts.add(hh)
        except Exception:  # noqa: BLE001
            pass
        decl_on = {s["host"] for s in self.sites
                   if s.get("probe") and s.get("host")}
        hosts = sorted(cfg_hosts | acc_hosts | decl_on)
        allow = [h for h in hosts if not self._probe_denied(h)[0]]
        deny = [h for h in hosts if self._probe_denied(h)[0]]
        msg = [f"将对这 {len(allow)} 个上游发检测请求（每站一次 /v1/models）：", ""]
        msg += [f"  · {h}" for h in allow[:24]]
        if len(allow) > 24:
            msg += [f"  … 其余 {len(allow) - 24} 个"]
        if deny:
            msg += ["", f"这 {len(deny)} 个永久禁探，不会请求："]
            msg += [f"  × {h}" for h in deny]
        msg += ["", "单并发、每站间隔 2 秒，只在点「生成」时执行。", "",
                "确认开启？"]
        if not messagebox.askyesno("开启全量线上检测", "\n".join(msg),
                                   parent=self):
            self.probe_all_var.set(False)
            return
        self.app.sites_glob["probe-all"] = True
        self._batch_probe_confirmed = True
        self._refresh_probe_ui()
        self.app.refresh_status()

    def manage_deny(self):
        """黑名单管理：内置三个只读，自定义可增删。"""
        if probe is None:
            messagebox.showwarning("不可用", "找不到 probe.py，黑名单不可用。",
                                   parent=self)
            return
        # 「保存之前名单里有什么」以声明文件里的条目为准（界面里的 sites_glob），不是以
        # probe 模块内存里那一份为准：probe 会把认不出的条目直接丢掉，按它算的话，
        # 那些条目既不出现在对话框里、也不算「被移除」，点一次保存就从文件里消失了 ——
        # 而生成器正是靠「名单里有认不出的条目就整次不检测」在保护使用者。
        known, unknown = split_deny_entries(self.app.sites_glob.get("probe-deny"))
        # 文件里重复写了内置站的行：对话框的自定义框里不显示（它们在上面的内置名单里），
        # 保存时原样留在文件里。
        builtin = [h for h in known if h in PROBE_DENY]
        before = sorted(h for h in known if h not in PROBE_DENY)
        d = DenyListDialog(self, entries=before, unknown=unknown)
        self.app.wait_window(d)
        if d.result is None:
            return
        after = sorted(set(d.result))
        removed = [h for h in before if h not in after]
        # 认不出的条目只要没有原样留下就算少了一条（对话框不允许带着认不出的行保存，
        # 所以走到这里时它们不是被删了就是被改写了）。改写成什么界面无从核对，一律确认。
        dropped = [item for item in unknown if item not in after]
        if removed or dropped:
            # 名单里少了任何一条都先确认。移除禁探 = 该站以后可能被探测，这是会向外
            # 发请求的方向；原先直接按对话框内容覆盖，什么都不改点保存也会抹掉条目。
            parts = []
            if removed:
                parts.append(("这 %d 个站将从自定义禁探名单移除：" % len(removed))
                             + chr(10) + chr(10)
                             + chr(10).join("  · " + h for h in removed)
                             + chr(10) + chr(10)
                             + "移除后，开启检测时它们**会**被发送请求。")
            if dropped:
                parts.append(("这 %d 行认不出的条目将不再留在名单里：" % len(dropped))
                             + chr(10) + chr(10)
                             + chr(10).join("  · " + item for item in dropped)
                             + chr(10) + chr(10)
                             + "它们本身拦不住任何站，但只要还在名单里，生成时就不发任何检测请求。"
                             + "去掉之后这层保护随之解除：请确认它们想禁的站已经用主机名写进名单。")
            if not messagebox.askyesno(
                    "确认移出禁探名单",
                    (chr(10) + chr(10)).join(parts) + chr(10) + chr(10) + "确认？",
                    parent=self):
                return
        after = sorted(set(after) | set(builtin)) if builtin else after
        probe.set_deny_hosts(after)
        if after:
            self.app.sites_glob["probe-deny"] = after
        elif self.app.sites_glob.get("probe-deny") != []:
            # 文件里本来就显式写着空名单（probe-deny: []）的，保存后仍是空名单，那一行留着。
            self.app.sites_glob.pop("probe-deny", None)
        self._refresh_probe_ui()
        self.app.refresh_status()

    def _on_probe_toggle(self):
        """勾选/取消「线上检测这个站」。只改声明，不立刻发请求。"""
        host = self.host_var.get().strip()
        denied, why = self._probe_denied(host)
        if denied:
            self.probe_var.set(False)
            messagebox.showwarning("不能开启", f"{host}\n\n{why}", parent=self)
            self._refresh_probe_ui()
            return
        want = bool(self.probe_var.get())
        site = self._cur()
        if site is None:
            if not want:
                return
            # 用户主动要开检测 —— 这才需要登记一条声明
            site = self._site_for_edit(host)
        site["probe"] = want
        self._refresh_probe_ui()
        self.app.refresh_status()

    def _on_update_toggle(self):
        """勾选/取消「每次生成都按声明更新这个站的模型」。只改声明，不发任何请求。"""
        host = self.host_var.get().strip()
        if not host:
            self.update_var.set(False)
            return
        want = bool(self.update_var.get())
        site = self._cur()
        if site is None:
            if not want:
                return
            site = self._site_for_edit(host)
        site["update"] = want
        self.app.refresh_status()

    def _site_for_edit(self, host):
        """要给一个还没登记的站写站级开关时，登记**下方各段正在使用的那个对象**。

        另建一个字典登记的话，下方的段块仍然拿着 refresh_sections 造出来的临时对象，
        用户接着改某一段时那个临时对象又被登记一次，同一个站就成了两条声明；再声明
        一次同一段，生成器报「同一主机同一段重复声明」，界面和一键脚本都生成不了。
        """
        site = getattr(self, "_view_site", None)
        if site is None or site.get("host") != host:
            site = {"host": host, "note": "", "sections": {}}
        site.setdefault("probe", False)
        site.setdefault("update", False)
        self._register(site)
        return site

    def _ensure(self, host):
        """
        取该站的声明记录；没有则返回一个**未登记**的临时对象。

        刻意不预填 config.yaml 的模型，也刻意不 append 到 self.sites ——
        浏览下拉框不是修改意图。若一选站就建声明，用户只是看看，一点生成
        就会把那个站（甚至那段）改写掉，或往 custom_models.yaml 里塞一堆空站。
        真正登记发生在 SectionBox._touch()，即用户点了某个按钮之后。
        """
        s = self._cur_for(host)
        if s is not None:
            return s
        return {"host": host, "note": "", "sections": {}, "_transient": True}

    def _register(self, site):
        """把临时站点正式登记进声明列表。同一个站只留一条记录。"""
        if getattr(site, "_transient", False) or site.get("_transient"):
            site.pop("_transient", None)
        for index, known in enumerate(self.sites):
            if known is site:
                return
            if known.get("host") == site.get("host"):
                # 这个站已经有一条记录，而界面正在编辑的是另一个对象：并成一条，
                # 留下正在编辑的那个（下方各段的修改都写在它上面）。
                for flag in ("probe", "update"):
                    site[flag] = bool(site.get(flag) or known.get(flag))
                for flag in ("probe_explicit", "update_explicit"):
                    if known.get(flag):
                        site[flag] = True
                if not site.get("note"):
                    site["note"] = known.get("note", "")
                for name, value in known.items():
                    if name not in site:
                        site[name] = value
                for section, body in (known.get("sections") or {}).items():
                    site.setdefault("sections", {}).setdefault(section, body)
                self.sites[index] = site
                return
        self.sites.append(site)

    def _cur_for(self, host):
        for s in self.sites:
            if s["host"] == host:
                return s
        return None

    def set_key_props(self, host, section, api_key, props):
        """
        给某站某段里的**某一个 api-key** 单独设属性。

        与段级 props 并存：段级先应用到全段，按键属性再叠加到那一条上。
        CPA 侧 priority/weight/prefix/proxy-url 都是逐条目字段，按 key
        各自不同完全合法 —— 之前「同站同段必须同档」是本工具的运维策略，
        不是 CPA 的强制（源码开头第 4 条写明了）。想全站同档就别用这个。
        """
        site = self._cur_for(host)
        if site is None:
            site = {"host": host, "note": "", "sections": {}}
            self.sites.append(site)
        sec = site["sections"].get(section)
        if sec is None:
            sec = {"mode": "append", "models": [], "base_path": "",
                   "verified_on": "", "source": "", "props": {}, "key_props": {}}
            site["sections"][section] = sec
        kp = sec.setdefault("key_props", {})
        if props:
            kp[api_key] = dict(props)
        else:
            kp.pop(api_key, None)
            if not kp:
                sec.pop("key_props", None)
        vals = list(self.combo["values"] or ())
        if host not in vals:
            self.combo["values"] = vals + [host]
        self.refresh_hosts()

    def set_section_props(self, host, section, props):
        """
        写入某站某段的属性覆盖（custom_models.yaml 的 props）。

        账号页改配置账号的属性走这里；与「站点模型」页的「站点属性…」
        共用同一份数据，两处改任一处结果一致。

        站点或该段还不存在时就地建一条声明 —— 用户既然改了属性，
        就是要把它固化下来，不能悄悄丢掉。
        """
        site = self._cur_for(host)
        if site is None:
            site = {"host": host, "note": "", "sections": {}}
            self.sites.append(site)
        sec = site["sections"].get(section)
        if sec is None:
            # 未声明过的段：默认 append（不动分档结果，只补属性覆盖），
            # 模型列表留空 —— 属性与模型是两件事，不该因为改属性而重写模型。
            sec = {"mode": "append", "models": [], "base_path": "",
                   "verified_on": "", "source": "", "props": {},
                   "key_props": {}}
            site["sections"][section] = sec
        if props:
            sec["props"] = dict(props)
        else:
            sec.pop("props", None)
        # 界面上的站点下拉要能看到这个站
        vals = list(self.combo["values"] or ())
        if host not in vals:
            self.combo["values"] = vals + [host]
        self.refresh_hosts()

    def add_site(self):
        host = simpledialog_ask(self.app, "新增站点", "这个站的上游地址里的主机名，\n例如 anyrouter.top")
        if not host:
            return
        host = host.strip().lower()
        host = host.split("://")[-1].split("/")[0]
        # 主机名按生成器的口径查（core.host_of）：空的、端口不是数字的写法它读不了，
        # 收下来的话整份站点声明下次都过不了生成器。
        try:
            usable = bool(host) and bool(core.host_of(host))
        except (core.InjectorError, ValueError):
            usable = False
        if not usable:
            messagebox.showwarning(
                "主机名不能用",
                "这里要填上游地址里的主机名，例如 anyrouter.top 或 example.com:8443；"
                "端口必须是数字。", parent=self)
            return
        if any(s["host"] == host for s in self.sites):
            messagebox.showinfo("已存在", f"{host} 已经在列表里了。", parent=self)
            return
        self.sites.append({"host": host, "note": "", "sections": {}})
        self.host_var.set(host)
        self.refresh_hosts()

    def del_site(self):
        h = self.host_var.get().strip()
        s = self._cur_for(h) if h else None
        if s is None:
            messagebox.showinfo("提示",
                                f"{h or '该站'} 还没有自定义模型设置，无需删除。\n"
                                "（它在现有 config.yaml 里，选项已列出但未改动）",
                                parent=self)
            return
        if messagebox.askyesno("确认",
                               f"删除 {h} 的自定义模型设置？\n"
                               "（不会改动 config.yaml 本身）", parent=self):
            self.sites.remove(s)
            self.refresh_hosts()

    def refresh_sections(self):
        for w in self.body.winfo_children():
            w.destroy()
        h = self.host_var.get().strip()
        self._refresh_probe_ui()
        if not h:
            self.src_lbl.configure(text="")
            self.profile_lbl.configure(text="（下拉框里没有可选站点）")
            ttk.Label(self.body, text="还没有可选站点。点「新增站点」开始。",
                      style="Muted.TLabel").pack(anchor="w", pady=20)
            return
        site = self._ensure(h)
        # 下方各段都写在这个对象上；站级开关登记时也要用它（见 _site_for_edit）。
        self._view_site = site
        in_cfg = h in (getattr(self, "config_snapshot", {}) or {})
        self.src_lbl.configure(text="来自现有 config.yaml" if in_cfg else "新增站点")
        self._render_profile(h, site)

        for sec, label in SECTION_ORDER:
            # 选中即呈现该段**现有内容**（模型 + 属性），直接就地改。
            # 不设「导入」这一步 —— 那会让用户看到空表而以为没东西。
            SectionBox(self.body, self.app, site, sec, label,
                       on_change=self._noop,
                       snap_models=config_models_for(self.config_snapshot, h, sec),
                       snap_props=config_props_for(self.config_snapshot, h, sec),
                       register=self._register).pack(fill="x", pady=(0, 10))
        # 换站后内容高度变了，滚动区要重算并回到顶部，否则会卡在上一个站的
        # 滚动位置、看起来像「这个站没内容」
        cv = getattr(self, "_body_canvas", None)
        if cv is not None:
            cv.update_idletasks()
            cv.configure(scrollregion=cv.bbox("all"))
            cv.yview_moveto(0.0)

    def _render_profile(self, host, site):
        """站点画像：这个站有几把密钥、各段几个模型、哪些是自定义的。"""
        rows = getattr(self.app.account_tab, "rows", [])
        keys = [r for r in rows
                if r["url"].strip().split("://")[-1].split("/")[0].lower() == host]
        type_counts = {}
        for r in keys:
            for t in r["types"]:
                type_counts[t] = type_counts.get(t, 0) + 1
        lines = [
            f"账号：{len(keys)} 把密钥"
            + ("（" + "、".join(f"{TYPE_LABEL.get(t, t)} {n}" for t, n in
                              sorted(type_counts.items())) + "）" if type_counts else
               "（账号表里没有这个站）")
        ]
        # 每段都报「现在几个 -> 生成后几个」。
        # 数字一律来自 write_preview（底层 core.preview_write），与注入器
        # 同一条路径。原先的「（已确认）」只看「有没有声明且声明里有模型」，
        # 把「用户根本没动过」标成已确认，而且完全不反映未声明段的补齐。
        parts = []
        for sec, label in SECTION_ORDER:
            have = config_models_for(self.config_snapshot, host, sec)
            decl = (site.get("sections") or {}).get(sec)
            if not have and decl is None:
                continue
            mode = None
            declared_names = []
            if decl is not None:
                m = decl.get("mode")
                if m and m != MODE_AUTO:
                    mode = m
                declared_names = [x.get("name") for x in (decl.get("models") or [])
                                  if isinstance(x, dict) and x.get("name")]
            pv = write_preview(sec, host, have, mode=mode,
                               declared=declared_names,
                               openai_site_exists=(sec == "openai-compatibility"
                                                   and bool(have)))
            if pv is None:
                parts.append(f"{label} 现有 {len(have)}（读不到目录，无法预估）")
            elif not pv.applies:
                parts.append(f"{label} {len(have)}（生成不改动）")
            elif len(pv.models) == len(have):
                parts.append(f"{label} {len(have)}（已是权威值）")
            else:
                src_tag = "声明" if mode else "自动补齐"
                parts.append(f"{label} {len(have)} → {len(pv.models)}（{src_tag}）")
        lines.append("模型：" + ("；".join(parts) if parts else "无"))
        self.profile_lbl.configure(text="\n".join(lines))

    def _noop(self):
        pass


class SectionBox(ttk.LabelFrame):
    """
    某站某段的编辑块。

    设计语义：**选中站点即呈现它现在的全部内容**（模型 + 属性），直接就地改。
    不设「导入现有」这一步 —— 那是多余的门槛，会让用户看到空表而以为没东西。
    现有内容来自 config.yaml；用户一旦动了某个按钮，才把这段固化成声明。
    """

    def __init__(self, master, app, site, section, label, on_change=None,
                 snap_models=None, snap_props=None, register=None):
        super().__init__(master, text=f"  {label}  ", padding=(12, 10, 12, 12))
        self.app = app
        self.site = site
        self.section = section
        self.on_change = on_change
        self.register = register
        # 现有配置里的内容（用于「选中即显示」）
        self.snap_models = list(snap_models or [])
        self.snap_props = dict(snap_props or {})
        self.declared = section in site["sections"]
        if self.declared:
            self.data = site["sections"][section]
            self.data.setdefault("mode", "append")
        else:
            # 未声明：以「现有配置」为编辑起点，模式取 MODE_AUTO。
            #
            # **不能默认 replace**（2026-10-14 实测的真缺陷）：replace 的语义是
            # 「该站只提供这些」，而未声明的段生成时实际走「保留现有 + 补齐标准
            # 模型」，两者相反。原先默认 replace 让用户看到的预览普遍低估改动
            # （51 段里只有 3 段算对），而且只要点一下单选按钮就把这段按 replace
            # 固化下来，工具从此不再补齐。
            self.data = {
                "mode": MODE_AUTO,
                "models": [{"name": n} for n in self.snap_models],
                "base_path": "", "verified_on": "", "source": "",
                "props": dict(self.snap_props),
            }
        self._touched = self.declared
        # 属性是否被用户改过（与「从现有配置继承」区分开，避免误标「已改」）
        self._props_dirty = bool(self.declared and self.data.get("props"))

        # 第一行：模式（左）+ 来源与计数（右）
        top = ttk.Frame(self)
        top.pack(fill="x")
        left = ttk.Frame(top)
        left.pack(side="left", fill="x", expand=True)
        self.mode_var = tk.StringVar(value=self.data["mode"])
        for val, text in MODE_CHOICES:
            ttk.Radiobutton(left, text=text, value=val, variable=self.mode_var,
                            command=self._on_mode).pack(anchor="w")
        self.hint = ttk.Label(left, text="", style="Muted.TLabel")
        self.hint.pack(anchor="w", pady=(2, 0))
        # 「跟随来源目录」时下面的改动不会保存；有这种改动时在这里写明（见 _refresh_unsaved）。
        # 平时不占位置，有话要说才显示。
        self.unsaved = ttk.Label(left, text="", style="Muted.TLabel", foreground=C_WARN,
                                 justify="left", wraplength=760)
        # 实时预览：说清这个模式到底会写出什么。
        # 没有它，用户点单选按钮看到的是同一份列表（那份列表是"你填的内容"，
        # 不是"结果"），会以为几个模式一样。
        # wraplength 不写死：硬编码 780 在窄窗时会把右侧徽标挤出可视区，
        # 用户会看到「14 个模型」被截成「4 个模型」。改为随容器宽度自适应。
        self.preview = ttk.Label(left, text="", style="Muted.TLabel",
                                 justify="left", wraplength=760)
        self.preview.pack(anchor="w", pady=(2, 0))
        # 截断的清单双击可看全。截断本身没问题，信息彻底拿不到才有问题。
        self._preview_full: list = []
        self._preview_custom: list = []
        self.preview.bind("<Double-1>", lambda _e: self._show_full_list())
        left.bind("<Configure>", self._on_left_resize)
        self._update_hint()

        self.badge = ttk.Label(top, text="", style="Section.TLabel", justify="right")
        self.badge.pack(side="right", anchor="ne")
        self._refresh_badge()

        # 过滤框：52 个模型（newapi 的 openai 段实测）靠滚动核对太费劲
        fbar = ttk.Frame(self)
        fbar.pack(fill="x", pady=(8, 2))
        ttk.Label(fbar, text="过滤：", style="Muted.TLabel").pack(side="left")
        self.filter_var = tk.StringVar()
        ttk.Entry(fbar, textvariable=self.filter_var, width=22).pack(side="left")
        self.filter_var.trace_add("write", lambda *a: self._refresh_tree())
        self.count_lbl = ttk.Label(fbar, text="", style="Muted.TLabel")
        self.count_lbl.pack(side="left", padx=(8, 0))

        mid = ttk.Frame(self)
        mid.pack(fill="x")
        card = ttk.Frame(mid, style="Card.TFrame", padding=1)
        card.pack(side="left", fill="both", expand=True)
        # 高度随内容涨，上限 14 行 —— 固定 7 行时长清单永远只能看一半
        self.tree = ttk.Treeview(card, columns=("name", "extra"), show="headings",
                                 height=7, selectmode="browse")
        self.tree.heading("name", text="模型名")
        self.tree.heading("extra", text="附加设置")
        # stretch=True + minwidth：窄窗时按比例收缩而不是把右列推出可视区
        self.tree.column("name", width=300, minwidth=160, anchor="w", stretch=True)
        self.tree.column("extra", width=280, minwidth=120, anchor="w", stretch=True)
        self.tree.tag_configure("odd", background=C_ROW_ALT)
        vs = ttk.Scrollbar(card, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=vs.set)
        self.tree.pack(side="left", fill="both", expand=True)
        vs.pack(side="left", fill="y")
        self.tree.bind("<Double-1>", lambda e: self.edit_model())

        side = ttk.Frame(mid)
        side.pack(side="left", fill="y", padx=(10, 0))
        ttk.Button(side, text="从模型库选", command=self.pick_from_library,
                   style="Accent.TButton").pack(fill="x", pady=(0, 4))
        ttk.Button(side, text="手动添加", command=self.add_model).pack(fill="x", pady=(0, 4))
        ttk.Button(side, text="编辑", command=self.edit_model).pack(fill="x", pady=(0, 4))
        ttk.Button(side, text="删除", command=self.del_model,
                   style="Danger.TButton").pack(fill="x")
        ttk.Separator(side, orient="horizontal").pack(fill="x", pady=(8, 6))
        ttk.Button(side, text="站点属性…", command=self.edit_props).pack(fill="x")
        # 属性行现在列全部字段（不再折叠成「另 N 项」），行会变长 —— 必须换行
        self.prop_lbl = ttk.Label(side, text="", style="Muted.TLabel",
                                  justify="left", wraplength=150)
        self.prop_lbl.pack(anchor="w", pady=(4, 0))
        self._refresh_prop_lbl()

        if section in BASE_PATH_SECTIONS:
            bp = ttk.Frame(self)
            bp.pack(fill="x", pady=(10, 0))
            ttk.Label(bp, text="协议子路径：", font=FONT).pack(side="left")
            self.bp_var = tk.StringVar(value=self.data.get("base_path", ""))
            ttk.Entry(bp, textvariable=self.bp_var, width=16).pack(side="left")
            ttk.Label(bp, text="一般留空。仅当该站把 Gemini 挂在子路径下才填，如 /gemini",
                      style="Muted.TLabel").pack(side="left", padx=(8, 0))
            self.bp_var.trace_add("write", lambda *a: self._save_bp())
        else:
            self.bp_var = None

        self._refresh_tree()
        self._refresh_unsaved()

    def _on_left_resize(self, event):
        """预览换行宽度跟容器走，别写死像素 —— 写死会在窄窗挤掉右侧徽标。"""
        w = max(320, event.width - 12)
        try:
            if abs(int(self.preview.cget("wraplength")) - w) > 16:
                self.preview.configure(wraplength=w)
                self.unsaved.configure(wraplength=w)
        except (tk.TclError, ValueError):
            pass

    def _unsaved_in_auto(self):
        """「跟随来源目录」时，下面哪几样与配置里现有的不一样（这些改动不会保存）。

        「跟随来源目录」就是不声明这一段：声明文件里没有它，生成时模型按来源目录算、
        属性沿用配置里现有的。所以这个状态下列表、属性里改过的内容都只停在界面上。

        为什么不干脆替用户存下来：存 = 把这一段登记成声明，而声明必须带模式。无论替用户
        选「只提供这些」还是「额外补这些」，这一段的模型都不再跟随来源目录，内置的站点
        知识（某些站的白名单、子路径）也会被这条声明整段盖掉 —— 用户只是想改个优先级，
        模型清单却跟着变了，比「没保存」更难发现。所以模式仍由用户自己选。
        界面仍然允许先改再选模式（改完列表再点「只提供这些」是常见的顺序），
        但没选之前必须如实显示「这些还没保存」，不能显示成已经改好了。
        """
        if self.mode_var.get() != MODE_AUTO:
            return []
        changed = []
        if list(self.data.get("models") or []) != [{"name": n} for n in self.snap_models]:
            changed.append("模型列表")
        # 属性按「实际会生效的结果」比：声明里的属性是盖在配置现有值上面的，没写的键沿用
        # 配置。直接拿声明里的属性去和配置比的话，一段声明里没写属性（空）而配置里有
        # priority 时两边必然不等 —— 使用者只是把模式改回「跟随来源目录」，没动过属性，
        # 却被告知「属性改动不会保存」。
        props = dict(self.data.get("props") or {})
        if {**self.snap_props, **props} != self.snap_props or self.data.get("key_props"):
            changed.append("属性")
        if str(self.data.get("base_path") or "").strip():
            changed.append("协议子路径")
        return changed

    def _refresh_unsaved(self):
        """有不会保存的改动时，在模式选项下面用警示色写明，并说清怎么让它生效。"""
        changed = self._unsaved_in_auto()
        if not changed:
            self.unsaved.configure(text="")
            self.unsaved.pack_forget()
            return
        self.unsaved.configure(
            text="⚠ 这一段选的是「跟随来源目录」，不写进声明文件：下面的"
                 + "、".join(changed) + "与配置里现有的不一样，但不会保存，生成时也不生效。" + chr(10)
                 + "要让它生效，请在上面改选「这个站只提供下面这些模型」或「标准模型之外，再额外补这些」。")
        if not self.unsaved.winfo_manager():
            self.unsaved.pack(anchor="w", pady=(2, 0), after=self.hint)

    def _touch(self):
        """用户真的改了这一段，才登记进站点声明。

        MODE_AUTO 表示「不声明这一段」—— 此时即使用户动了别的东西（比如改了
        模型列表），也不能把它登记成声明，否则生成语义会从「补齐」变成别的。
        想声明就得显式选 replace / append。
        不登记 = 不保存，所以这时界面上要写明哪些改动没保存（_refresh_unsaved），
        属性那一行也不能标成「已改」（_refresh_prop_lbl）。
        """
        if self.mode_var.get() == MODE_AUTO:
            self._unregister_section()
            self._refresh_badge()
            self._update_preview()
            self._refresh_unsaved()
            self._refresh_prop_lbl()
            return
        if not self._touched:
            self.site["sections"][self.section] = self.data
            self._touched = True
        self._refresh_badge()
        self._update_preview()
        self._refresh_unsaved()
        self._refresh_prop_lbl()
        if self.register is not None:
            self.register(self.site)

    def _unregister_section(self):
        """把这一段从声明里撤掉（切回「保持自动」时用）。"""
        if self.section in self.site.get("sections", {}):
            self.site["sections"].pop(self.section, None)
        self._touched = False

    def _mode_arg(self):
        """传给 core.preview_write 的 mode：MODE_AUTO 要翻成 None（= 未声明）。"""
        m = self.mode_var.get()
        return None if m == MODE_AUTO else m

    def _update_hint(self):
        mode = self.mode_var.get()
        if mode == MODE_AUTO:
            self.hint.configure(
                text="不声明这一段。生成时保留配置里现有的，再补齐标准模型")
        elif mode == "replace":
            self.hint.configure(text="该站只写这些模型；写它没有的会请求失败（503）。"
                                     "清单留空 = 该站不提供这一类型，生成时跳过")
        else:
            self.hint.configure(text="系统自动算出标准清单，再把你列的加进去")
        self._update_preview()

    def _update_preview(self):
        """把「这个模式会写出什么」算出来给用户看。

        数字**全部来自 core.preview_write**，与注入器写盘同一条路径。
        界面绝不自己复刻分档/合并逻辑 —— 2026-10-14 实测：复刻那份漏了
        apply_alias_suffixes 也漏了 union，51 个段里只有 3 段算对。
        """
        declared = [m.get("name") for m in self.data.get("models") or []
                    if isinstance(m, dict) and m.get("name")]
        host = self.site.get("host", "")
        mode = self._mode_arg()
        oa_exists = (self.section == "openai-compatibility"
                     and bool(self.snap_models))
        cur = write_preview(self.section, host, self.snap_models,
                            mode=mode, declared=declared,
                            openai_site_exists=oa_exists)
        if cur is None:
            # 真实原因只有一种：目录读不到。不要在「算出空清单」时也报这句
            # —— 那是假提示（muyuan.do 的 claude 段实测踩到过）。
            self.preview.configure(
                text="（读不到模型目录 models-cache.json，无法预览会写出什么）")
            return

        lines = []
        # 完整清单在**所有**分支都要设 —— 原先只在 applies 分支设，
        # openai 既有站点（applies=False）走提前 return，双击就拿不到清单。
        self._preview_full = list(cur.models)
        self._preview_custom = []
        if not cur.applies:
            lines.append("生成时这一段的模型清单**不会被改动** —— " + cur.note)
            lines.append("  现在是 %d 个。要改模型请显式选上面的 replace 或 append。"
                         % len(cur.models))
            self.preview.configure(text=chr(10).join(lines))
            return

        tier = set(plan_models().get(core.SECTION_KIND.get(self.section), ()))
        custom_only = [m for m in cur.models if m not in tier]
        # 完整清单上面已设；这里只补「仅自定义」那份
        self._preview_custom = list(custom_only)
        lines.append("生成后这一段会有 %d 个模型（%s）" % (len(cur.models), cur.note))
        if custom_only:
            shown = custom_only[:6]
            tail = ("，另有 %d 个（双击这里看全部）" % (len(custom_only) - len(shown))
                    if len(custom_only) > len(shown) else "")
            lines.append("  其中 %d 个不在标准清单里：%s%s"
                         % (len(custom_only), "、".join(shown), tail))

        # 与其它模式对比：逐个列出，而不是只跟"另一个"比。
        # 原先只跟"另一个"比，且因为 replace 恒是 append 的子集，
        # delta 恒为空，于是恒显示「完全相同」—— 与同屏数字直接冲突。
        others = []
        for val, _text in MODE_CHOICES:
            if val == self.mode_var.get():
                continue
            o = write_preview(self.section, host, self.snap_models,
                              mode=(None if val == MODE_AUTO else val),
                              declared=declared,
                              openai_site_exists=oa_exists)
            if o is None:
                continue
            tag = {MODE_AUTO: "保持自动", "replace": "只提供这些",
                   "append": "额外补这些"}.get(val, val)
            if not o.applies:
                others.append("「%s」= 不动（%d 个）" % (tag, len(o.models)))
            else:
                others.append("「%s」= %d 个" % (tag, len(o.models)))
        if others:
            lines.append("  其它选项：" + "；".join(others))
        self.preview.configure(text=chr(10).join(lines))

    def _show_full_list(self):
        """弹窗列出这一段生成后的完整模型清单（预览行双击触发）。"""
        if not self._preview_full:
            return
        win = tk.Toplevel(self)
        win.title("完整清单 — " + dict(SECTION_ORDER).get(self.section, self.section))
        win.transient(self.app)
        frm = ttk.Frame(win, padding=14)
        frm.pack(fill="both", expand=True)
        ttk.Label(frm, text="生成后这一段会有 %d 个模型" % len(self._preview_full),
                  style="Title.TLabel").pack(anchor="w")
        tier = set(plan_models().get(core.SECTION_KIND.get(self.section), ()))
        ttk.Label(frm, text="带 ★ 的是来源目录最新、次最新系列；"
                            "其余是你的列表或站方自造型号。",
                  style="Muted.TLabel").pack(anchor="w", pady=(2, 8))
        card = ttk.Frame(frm, style="Card.TFrame", padding=1)
        card.pack(fill="both", expand=True)
        txt = tk.Text(card, wrap="none", font=("Consolas", 10),
                      background=C_CARD, foreground=C_TEXT, relief="flat",
                      padx=10, pady=8, height=18)
        vs = ttk.Scrollbar(card, orient="vertical", command=txt.yview)
        txt.configure(yscrollcommand=vs.set)
        txt.pack(side="left", fill="both", expand=True)
        vs.pack(side="left", fill="y")
        for i, m in enumerate(self._preview_full, 1):
            txt.insert("end", "%3d. %s %s%s"
                       % (i, "★" if m in tier else "  ", m, chr(10)))
        txt.configure(state="disabled")
        ttk.Button(frm, text="关闭", command=win.destroy).pack(anchor="e", pady=(8, 0))
        fit_dialog(win, min_w=520, shrink=(txt,))

    def _on_mode(self):
        """只在值真的变了时才动声明。

        点【已经选中】的那一项不该产生任何副作用 —— 原先会：Radiobutton 的
        command 每次点击都触发，_touch() 于是把这段登记成声明，用户只是
        确认一下自己选的是哪项，配置语义就被改掉了（实测确认）。
        """
        new = self.mode_var.get()
        old = self.data.get("mode")
        if new == old and self._touched == (new != MODE_AUTO):
            return
        self.data["mode"] = new
        self._touch()
        self._update_hint()
        if new != MODE_AUTO and old == MODE_AUTO:
            self._warn_refused_names()

    def _warn_refused_names(self):
        """这一段刚登记成声明：列表里若有生成器不接受的模型名，当场说明。

        列表是从现有配置带过来的，配置里的模型名不受声明文件那条规则的约束（带冒号的
        名字很常见）。不说的话要等点生成才被拦下，那时使用者已经想不起是哪一步带进来的。
        """
        refused = []
        for model in self.data.get("models") or []:
            name = model.get("name") if isinstance(model, dict) else model
            try:
                core._validate_model_name(name, "")
            except core.InjectorError:
                refused.append(str(name))
        if refused:
            messagebox.showwarning(
                "列表里有生成器不接受的模型名",
                "这一段的列表里有 %d 个模型名不符合声明文件的规则（只能用字母、数字和 . _ / -）："
                % len(refused) + chr(10) + chr(10)
                + chr(10).join("  · " + name[:80] for name in refused[:10])
                + (chr(10) + "  ……另有 %d 个" % (len(refused) - 10) if len(refused) > 10 else "")
                + chr(10) + chr(10)
                + "它们是从现有配置里带过来的。带着它们点生成会被拦下（不会改动任何文件）："
                  "请选中后点「编辑」改名或点「删除」；想让这一段保持原样，改回「跟随来源目录」即可。",
                parent=self)

    def _save_bp(self):
        if self.bp_var is not None:
            self.data["base_path"] = self.bp_var.get().strip()
            self._touch()

    def _refresh_badge(self):
        """右上角徽标：生成后会有几个模型、这段有没有被声明。

        显示的是**将写出数**而不是「你填了几个」—— 后者在未声明段会与实际
        相差很大（muyuan.do 的 openai 段实测 1 vs 40）。
        「已声明」也不再写成「已改」：原先只要渲染一下就显示「已改」，
        用户只是在看，界面却说已经改了。
        """
        host = self.site.get("host", "")
        declared = [m.get("name") for m in self.data.get("models") or []
                    if isinstance(m, dict) and m.get("name")]
        oa_exists = (self.section == "openai-compatibility"
                     and bool(self.snap_models))
        pv = write_preview(self.section, host, self.snap_models,
                           mode=self._mode_arg(), declared=declared,
                           openai_site_exists=oa_exists)
        if self.mode_var.get() == MODE_AUTO:
            tag = "未声明（自动）"
        else:
            tag = "已声明为 " + ("白名单" if self.mode_var.get() == "replace"
                                 else "追加")
        if pv is None:
            self.badge.configure(text=f"列表 {len(declared)} 个 · {tag}")
        elif not pv.applies:
            self.badge.configure(text=f"生成不改动 · 现有 {len(pv.models)} 个 · {tag}")
        else:
            self.badge.configure(
                text=f"生成后 {len(pv.models)} 个 · 列表 {len(declared)} 个 · {tag}")

    def _refresh_tree(self, keep=None):
        """重建列表。

        keep = 要保持选中的下标（操作后不该把选择丢掉）。
        iid 仍用 data["models"] 的真实下标 —— 过滤只影响显示哪些行，
        不影响 _sel() 拿到的下标，所以编辑/删除始终作用在正确的那一项。
        """
        if keep is None:
            keep = self._sel()
        q = ""
        try:
            q = self.filter_var.get().strip().lower()
        except AttributeError:
            pass
        self.tree.delete(*self.tree.get_children())
        shown = 0
        total = len(self.data["models"])
        for i, m in enumerate(self.data["models"]):
            if q and q not in str(m.get("name", "")).lower():
                continue
            shown += 1
            bits = []
            if m.get("required") is True:
                bits.append("必须保留")
            if m.get("display-name"):
                bits.append(f"显示名 {m['display-name']}")
            if m.get("max-context-length"):
                bits.append(f"上下文 {m['max-context-length']}")
            if m.get("is-compat"):
                bits.append("兼容模式")
            if m.get("thinking"):
                bits.append("思考档位")
            if m.get("image"):
                bits.append("画图")
            if m.get("display-name"):
                pass  # 已在上面列出
            if m.get("force-mapping"):
                bits.append("强制映射")
            if m.get("support-configuration-update"):
                bits.append("轮内调参")
            if m.get("input-modalities"):
                bits.append("输入 " + ",".join(m["input-modalities"]))
            if m.get("output-modalities"):
                bits.append("输出 " + ",".join(m["output-modalities"]))
            if m.get("use-max-completion-tokens"):
                bits.append("max_completion_tokens")
            # ref 不列：它是本工具推导上下文长度用的内部字段，
            # 从不写进 config.yaml（见 _render_model_entry），列出来会让用户
            # 以为配置里有这一项。
            tags = ("odd",) if shown % 2 else ()
            self.tree.insert("", "end", iid=str(i), tags=tags,
                             values=(m["name"], "，".join(bits)))
        try:
            self.count_lbl.configure(
                text=(f"显示 {shown} / 共 {total} 个" if q
                      else f"共 {total} 个"))
        except AttributeError:
            pass
        # 高度随内容涨，封顶 14 行（再多就靠滚动条）
        self.tree.configure(height=max(4, min(14, shown or 1)))
        # 恢复选择 —— 原先每次刷新都把选中状态丢掉，连续编辑很烦
        if keep is not None and str(keep) in self.tree.get_children():
            self.tree.selection_set(str(keep))
            self.tree.see(str(keep))
        self._refresh_badge()

    def _sel(self):
        sel = self.tree.selection()
        return int(sel[0]) if sel else None

    def edit_props(self):
        """改该站该段的属性（优先级、权重、前缀、代理等）。"""
        d = PropertyDialog(self.app, self.section,
                           props=self.data.get("props") or {},
                           host=self.site.get("host", ""))
        self.app.wait_window(d)
        if d.result is None:
            return
        # 判「值真的变了」，不是「打开过对话框」。原先无条件置 True，
        # 于是点开看一眼再点确定就亮「已改」，与模式单选按钮同一类问题。
        before = dict(self.data.get("props") or {})
        after = dict(d.result or {})
        if after == before:
            return
        if after:
            self.data["props"] = after
        else:
            self.data.pop("props", None)
        self._props_dirty = True
        self._touch()
        self._refresh_prop_lbl()
        if self.mode_var.get() == MODE_AUTO and "属性" in self._unsaved_in_auto():
            # 刚在对话框里点了「确定」，最容易以为已经改好了：当场说明这次改动还没保存。
            messagebox.showinfo(
                "属性改动还没有生效",
                "这一段选的是「跟随来源目录」，不写进声明文件，所以刚才改的属性不会保存，"
                "生成时也不生效。" + chr(10) + chr(10)
                + "要让它生效：在这一段上方改选「这个站只提供下面这些模型」或"
                  "「标准模型之外，再额外补这些」，刚才改的属性会一并保存。",
                parent=self)

    def _refresh_prop_lbl(self):
        """
        属性行显示**现状**：既有配置里的值 + 你改过的值。
        只显示「已改」而不显示现状，用户就不知道当前是什么、也就无从判断要不要改。

        「跟随来源目录」时属性改动不保存（见 _unsaved_in_auto）：这一行只列配置里实际
        会留下的值，并标「改动未保存」，不把没保存的改动显示成现状，也不标「已改」。
        """
        cur = dict(self.snap_props or {})
        unsaved = "属性" in self._unsaved_in_auto()
        chg = {} if unsaved else (self.data.get("props") or {})
        eff = {**cur, **chg}
        if unsaved:
            mark = "（改动未保存）"
        else:
            mark = "（已改）" if self._props_dirty and self.mode_var.get() != MODE_AUTO else ""
        if not eff:
            self.prop_lbl.configure(text="（该段无属性）" + mark)
            return
        # 全部列出来，不折叠。原先把四大字段之外的一律写成「另 N 项」，
        # 关键开关（关闭冷却、关闭 Codex 伪装、重建中途系统消息）就此看不见 ——
        # 而这些恰恰是会改变调用行为的。
        order = ("priority", "weight", "prefix", "proxy-url",
                 "excluded-models", "request-retry", "disable-cooling",
                 "websockets", "alpha-search", "disable-codex-cloaking",
                 "rebuild-mid-system-message", "native-tool-search",
                 "experimental-cch-signing")
        show = []
        for k in order:
            if k in eff:
                v = eff[k]
                if isinstance(v, bool):
                    v = "开" if v else "关"
                elif isinstance(v, (list, tuple)):
                    v = ",".join(str(x) for x in v) or "（空）"
                show.append(f"{k}={v}")
        for k in sorted(eff):
            if k not in order:
                show.append(f"{k}={eff[k]}")
        self.prop_lbl.configure(
            text="属性：" + chr(10).join(show) + mark)

    def pick_from_library(self):
        """从线上权威模型目录里勾选，避免手打模型名出错。"""
        d = ModelPickerDialog(self.app, self.section,
                              existing={m["name"] for m in self.data["models"]})
        self.app.wait_window(d)
        if d.result:
            # 模型库里的名字来自线上目录，不保证都符合声明文件的规则：不合规的不加进列表，
            # 并说明是哪几个（加进去的话点生成时会被拦下）。
            refused = []
            for n in d.result:
                try:
                    core._validate_model_name(n, "")
                except core.InjectorError:
                    refused.append(str(n))
                    continue
                self.data["models"].append({"name": n})
            if refused:
                messagebox.showwarning(
                    "有几个模型没有加入",
                    "这些模型名不符合声明文件的规则（只能用字母、数字和 . _ / -），没有加入列表："
                    + chr(10) + chr(10) + chr(10).join("  · " + name[:80] for name in refused[:10])
                    + (chr(10) + "  ……另有 %d 个" % (len(refused) - 10) if len(refused) > 10 else ""),
                    parent=self)
            if len(refused) < len(d.result):
                self._touch()
                self._refresh_tree()

    def _name_taken(self, name, skip=None):
        """这一段里是不是已经有同名的模型（skip：正在编辑的那一项的位置，不和自己比）。

        同一段里同名的模型生成器直接拒绝（「模型重复声明」），所以不让它进列表。
        """
        taken = any(index != skip and isinstance(model, dict) and model.get("name") == name
                    for index, model in enumerate(self.data["models"]))
        if taken:
            messagebox.showwarning(
                "模型已经在列表里",
                f"这一段里已经有 {name} 了。同一段里同一个模型只能写一次；要改它的设置，请选中它点「编辑」。",
                parent=self)
        return taken

    def add_model(self):
        d = ModelDialog(self.app, self.section)
        self.app.wait_window(d)
        if d.result and not self._name_taken(d.result.get("name")):
            self.data["models"].append(d.result)
            self._touch()
            self._refresh_tree()

    def edit_model(self):
        i = self._sel()
        if i is None:
            messagebox.showinfo("提示", "先选中一个模型。", parent=self)
            return
        d = ModelDialog(self.app, self.section, self.data["models"][i])
        self.app.wait_window(d)
        if d.result and not self._name_taken(d.result.get("name"), skip=i):
            self.data["models"][i] = d.result
            self._touch()
            self._refresh_tree()

    def del_model(self):
        i = self._sel()
        if i is None:
            messagebox.showinfo("提示", "先选中一个模型。", parent=self)
            return
        del self.data["models"][i]
        self._touch()
        self._refresh_tree()


def _property_schema_snapshot(sections, *, key_entry=False):
    """Read target fields without sharing the generator's mutable schema state."""
    import runtime_contracts as runtime
    sections = list(dict.fromkeys(sections))
    private = set(runtime.CAPABILITIES)
    private.update(name for fields in runtime.CAPABILITY_FIELDS.values() for name in fields)
    candidates = [os.path.join(core.program_dir(), 'runtime', 'capabilities.json')]
    bundle = getattr(sys, '_MEIPASS', None)
    if bundle:
        candidates.append(os.path.join(bundle, 'runtime', 'capabilities.json'))
    descriptor = next((path for path in dict.fromkeys(candidates) if os.path.lexists(path)), None)
    schema, capabilities, failed = None, {}, False
    if descriptor is not None:
        try:
            # Deliberately no identity/mtime cache: a replaced binary must be
            # hashed again both when the dialog opens and before it saves.
            contract = runtime.load_verified_contract(descriptor)
            if contract.schema_version == 2 and contract.server_schema_json is not None:
                schema = json.loads(contract.server_schema_json)
                capabilities = contract.capabilities
        except runtime.RuntimeContractError:
            failed = True
    fields, types = {}, {}
    for section in sections:
        if schema is not None:
            actual = dict(schema['section_field_types'].get(section, {}))
            allowed = set(schema['section_fields'].get(section, ())) - private
        else:
            # Public fallback remains usable for ordinary declarations. It can
            # never grant private flags, even while a generation worker has
            # temporarily overlaid them onto core.SECTION_FIELDS.
            actual = dict(core._property_types(section))
            allowed = set(core.SECTION_FIELDS.get(section, ())) - private
        types[section] = {name: actual.get(name, '').strip() for name in allowed}
        # 生成配置不写模型名前缀（core._parse_props 会忽略 prefix 声明），界面不再提供编辑。
        allowed.discard('prefix')
        types[section].pop('prefix', None)
        fields[section] = allowed
    for name, declaration in capabilities.items():
        section = declaration['section']
        if (section in fields and schema['section_field_types'].get(section, {}).get(name) == 'bool'):
            fields[section].add(name)
            types[section][name] = 'bool'
    # Generator controls are declaration metadata, separate from CPA's schema.
    for section in sections:
        if section in core.TYPE_TO_SECTION.values() and not (key_entry and section == core.SECTION_OPENAI):
            fields[section].update(core.GENERATOR_PROPS)
            types[section].update(core.GENERATOR_PROPS)
    return {'fields': fields, 'types': types, 'runtime_descriptor': descriptor,
            'runtime_verified': schema is not None, 'runtime_error': failed}


class PropertyDialog(tk.Toplevel):
    """
    编辑一个站点的「属性」—— 优先级、权重、前缀、代理等。

    这是「对原有配置里的上游做修改」的入口：这些字段原来只写在 config.yaml 里，
    现在可以在界面上改，生成时覆盖过去。清空输入会移除声明中的该项覆盖；
    指针布尔选择“继承全局”、普通布尔选择“继承默认”时删除声明键；
    true/false 则明确保存。字段来自本次校验的运行文件，保存前会重新校验。
    """

    # 两种布尔都保留未声明状态；*bool 继承全局，bool 继承运行时默认。
    INHERIT_BOOL = "继承全局"
    INHERIT_DEFAULT = "继承默认"

    # (字段名, 中文标签, 类型, 说明, 留空意味着什么, 推荐值, 推荐理由)
    # 「留空意味着什么」与「推荐理由」都取自 CLIProxyAPI 源码注释
    # （internal/config/config_types.go）与用户现有工作配置的实际分布，
    # 不是猜的。推荐值为 None 表示「推荐留空」—— 对绝大多数字段，
    # 留空就是推荐状态（用户 102 条工作配置里这些开关几乎全空）。
    FIELDS = [
        ("priority", "优先级", "int",
         "数值越大越优先",
         "沿用该站现有档位",
         None, "工具会自动沿用该站现档，一般不用手改"),
        ("weight", "权重", "int",
         "只在加权轮询策略下生效",
         "默认 1（每把等权）",
         None, "同优先级内按权重分配流量；留空使用 CPA 默认值"),
        ("prefix", "模型前缀", "str",
         "给模型名加命名空间，避免与别的段抢额度",
         "不加前缀",
         None, "只在同一模型被多个段同时提供、需要区分来源时才用"),
        ("proxy-url", "代理地址", "str",
         "该条目单独走代理，如 http://127.0.0.1:7890",
         "继承全局代理设置",
         None,
         "填写已验证可用的 HTTP(S)/SOCKS 代理；普通代理不保证改写 TLS 指纹，"
         "留空继承全局配置"),
        ("excluded-models", "屏蔽模型", "list",
         "逗号分隔。这些模型不会出现在 /v1/models",
         "不屏蔽",
         None, "只有想对下游隐藏某些模型时才用"),
        ("request-retry", "重试次数", "int",
         "该条目的请求重试上限",
         "用全局设置",
         None, "全局已有设置，逐条目覆盖没必要"),
        ("disable-cooling", "关闭冷却", "bool",
         "true = 失败后不进入冷却",
         "继承全局（冷却开启）",
         None,
         "冷却是对站方的保护：关掉后失败的 Key 会被反复重试，容易触发风控。"
         "你的配置 102 条里只有 9 条设了它"),
        ("websockets", "兼容 WebSocket（共享路由）", "bool",
         "仅 Codex 段。控制原有共享路由的 WebSocket 选择；不控制原生独立账号路由",
         "CPA 默认关闭（不写覆盖）", None,
         "只在上游支持相应传输时开启；原生独立路由使用下方原生开关"),
        ("native-responses", "原生 Codex HTTP", "bool",
         "保留同协议 Responses 等 HTTP 请求与响应；需要配套运行文件",
         "跟随生成器按实际能力启用", None, "显式 false 保持兼容路径，继承不写覆盖"),
        ("native-messages", "原生 Claude Messages HTTP", "bool",
         "保留同协议 Messages 与计数请求；需要配套运行文件",
         "跟随生成器按实际能力启用", None, "显式 false 保持兼容路径，继承不写覆盖"),
        ("native-gemini", "原生 Gemini HTTP", "bool",
         "保留同协议生成、流式和计数请求；需要配套运行文件",
         "跟随生成器按实际能力启用", None, "显式 false 保持兼容路径，继承不写覆盖"),
        ("native-openai-chat", "原生 OpenAI Chat HTTP", "bool",
         "保留同协议 Chat 请求与响应；需要配套运行文件",
         "跟随生成器按实际能力启用", None, "显式 false 保持兼容路径，继承不写覆盖"),
        ("identity-mode", "客户端身份策略（生成器）", "str",
         "force = 身份头缺失或是 $ 透传模板时写死官方客户端头；passthrough = 改成 $ 透传；inherit = 保留原样",
         "跟随生成器默认（force，保证经 CPA 与直连等效）", None,
         "上游按 UA / originator 白名单准入时，这一项决定调用能否通过。"
         "留空即 force；只有需要转发调用方身份时才选 passthrough"),
        ("preserve-client-identity", "保留调用者身份（生成器，旧写法）", "bool",
         "true = 等价于客户端身份策略 passthrough；保留仅为兼容旧声明",
         "继承默认（交给 identity-mode 决定）", None,
         "新声明请直接用上面的「客户端身份策略」。此项只影响生成声明；"
         "显式声明的头仍优先，普通自定义头和认证信息保留"),
        ("native-websockets", "原生 WebSocket（独立账号路由）", "bool",
         "仅 Codex 段。使用生成的独立账号路由；与共享兼容开关独立",
         "跟随实际能力及既有本地身份生成路由", None,
         "需要使用输出清单中的原生 base path；显式 false 不生成该原生路由"),
        ("alpha-search", "内测搜索", "bool",
         "仅 Codex 段。允许该 Key 服务 Alpha Search 端点",
         "关闭",
         None, "Alpha Search 是 Codex 官方内测端点，中转站不提供"),
        ("disable-codex-cloaking", "关闭 Codex 伪装", "bool",
         "仅 Codex 段。true = 不再伪装成官方 Codex CLI",
         "继承全局（伪装开启）",
         None,
         "伪装让请求看起来像官方 Codex CLI，关掉容易被站方识别。"
         "只有该站明确拒绝伪装时才设为 true"),
        ("rebuild-mid-system-message", "重建中途系统消息", "bool",
         "仅 Claude 段。把 role=system 的消息挪进顶层 system 字段",
         "关闭",
         None,
         "只在站方不接受 messages 里的 system role 时才需要。"
         "你的配置 60 条里只有 1 条开了它"),
        ("native-tool-search", "原生工具搜索", "bool",
         "仅 Claude 段。信任自建 base-url 支持原生工具搜索",
         "关闭",
         None,
         "源码原话：官方 api.anthropic.com 凭证不需要它就已启用。"
         "只有自建 base-url 且确认支持 defer_loading 时才设为 true"),
        ("experimental-cch-signing", "实验性签名", "bool",
         "仅 Claude 段。**已废弃**",
         "关闭（签名自动生效）",
         None,
         "源码注释写明「retained for configuration compatibility」——"
         "CCH 签名对 Claude OAuth 与受支持的直连上游自动生效，填了没用"),
    ]

    @classmethod
    def _field_specs(cls, sections, schema=None):
        """Use a local verified target snapshot; never mutate core globals."""
        schema = _property_schema_snapshot(sections) if schema is None else schema
        allowed = set().union(*(set(schema['fields'].get(s, ())) for s in sections))
        types = {}
        for section in sections:
            section_types = schema['types'].get(section, {})
            for name in schema['fields'].get(section, ()):
                types.setdefault(name, set()).add(section_types.get(name, "").strip())
        specs = []
        known = {field[0] for field in cls.FIELDS}
        for field in cls.FIELDS:
            name, label, kind, hint, blank, rec, why = field
            if name not in allowed:
                continue
            if kind == 'bool' and not types.get(name, set()) <= {'bool', '*bool'}:
                continue
            if "*bool" in types.get(name, ()):
                kind = "pointer-bool"
                hint = "选择 true 或 false 明确覆盖此开关；选择继承则删除该字段。"
                blank = "继承全局设置（不写该字段）"
            specs.append((name, label, kind, hint, blank, rec, why))
        for name in sorted(allowed - known):
            if types.get(name) and types[name] <= {'bool', '*bool'}:
                kind = 'pointer-bool' if '*bool' in types[name] else 'bool'
                specs.append((name, name, kind,
                              "CPA 实际 schema 中的布尔开关；true/false 明确覆盖。",
                              ("继承全局设置（不写该字段）" if kind == 'pointer-bool'
                               else "继承默认设置（不写该字段）"), None,
                              "只为确实需要覆盖的站点选择 true 或 false"))
        return specs

    @classmethod
    def _boolean_control_state(cls, kind, value):
        inherit = cls.INHERIT_BOOL if kind == 'pointer-bool' else cls.INHERIT_DEFAULT
        control = 'pointer-bool' if kind == 'pointer-bool' else 'default-bool'
        return control, inherit if value is None else ('true' if value else 'false'), inherit

    def __init__(self, master, section, props=None, host="", multi=False,
                 probe_host=None, key_entry=False):
        """
        section 可以是单个段名，也可以是段名列表（批量改时用）。
        传列表时字段取各段的**并集**，标题与说明相应调整。
        """
        super().__init__(master)
        secs = list(section) if isinstance(section, (list, tuple, set)) else [section]
        self.sections = secs
        self.key_entry = key_entry
        self._property_schema = _property_schema_snapshot(secs, key_entry=key_entry)
        self.multi = bool(multi) or len(secs) > 1
        self.title(("批量改属性 — " + host) if self.multi
                   else ("站点属性 — " + host))
        self.result = None
        self.section = secs[0] if len(secs) == 1 else None
        # 用于查检测依据的主机名。host 有时带装饰文字（如「x 的这一条密钥」），
        # 那种不能拿去查 PROBE_HINTS_BY_HOST，所以单独传。
        self.probe_host = (probe_host if probe_host is not None
                           else (host if not self.multi else ""))
        props = dict(props or {})
        self._original_props = copy.deepcopy(props)
        self.transient(master)
        self.grab_set()

        frm = ttk.Frame(self, padding=14)
        frm.pack(fill="both", expand=True)
        ttk.Label(frm, text=("批量改属性：" + host) if self.multi
                  else ("站点属性：" + host), style="Title.TLabel").pack(anchor="w")
        if self.multi:
            ttk.Label(frm,
                      text=(f"将同时改这 {len(secs)} 个段的属性：\n"
                            + "、".join(dict(SECTION_ORDER).get(s, s) for s in secs)
                            + "\n每段内所有账号共享同一套属性（CLIProxyAPI 的调度不变式）。\n"
                            "输入框清空会移除属性覆盖；布尔开关选择相应继承项。"),
                      style="Muted.TLabel", justify="left").pack(anchor="w", pady=(2, 10))
        else:
            ttk.Label(frm, text="修改会应用到该站该段的全部条目。输入框清空会移除属性覆盖。",
                      style="Muted.TLabel").pack(anchor="w", pady=(2, 10))

        # 总说明：直接回答「不能全空白」这个疑问 —— 留空就是推荐状态。
        ttk.Label(frm,
                  text=("布尔开关有三种状态：继承、true、false。"
                        "继承会删除覆盖，true/false 会明确保存。" + chr(10) +
                        "“全部清空”和“按推荐设置”会将这些开关恢复为继承。"
                        "指针开关继承全局，普通开关跟随 CPA 或生成器默认；各项下方有说明。"),
                  style="Muted.TLabel", justify="left",
                  wraplength=620).pack(anchor="w", pady=(0, 8))

        # 检测依据横幅：只有真探过并得出明确结论的站才有
        hint = (getattr(core, "PROBE_HINTS_BY_HOST", {}) or {}).get(self.probe_host)
        if hint:
            bits = []
            if hint.get("needs_tls"):
                bits.append("TLS 握手存在差异，尚不能证明是指纹限制；"
                            "只有经过验证的外部代理才应填写到代理地址")
            if hint.get("needs_identity"):
                bits.append("该站校验客户端身份 —— 保持 claude 段伪装开启"
                            "（别勾「关闭 Codex 伪装」）")
            if bits:
                ttk.Label(frm, text=("检测依据：" + chr(10) + chr(10).join("· " + b for b in bits)),
                          style="Muted.TLabel", justify="left",
                          wraplength=620).pack(anchor="w", pady=(0, 8))

        # 按钮先 pack(side="bottom") 占住底边 —— pack 顺序很关键：
        # 先把按钮钉住，剩余空间才给字段区，字段再多也挤不掉按钮。
        btns = ttk.Frame(frm)
        btns.pack(side="bottom", fill="x", pady=(12, 0))
        ttk.Button(btns, text="全部清空", command=self._clear).pack(side="left")
        ttk.Button(btns, text="按推荐设置", command=self._fill_recommended,
                   style="Accent.TButton").pack(side="left", padx=(8, 0))
        ttk.Button(btns, text="取消", command=self.destroy).pack(side="right", padx=(8, 0))
        ttk.Button(btns, text="确定", command=self._ok,
                   style="Accent.TButton").pack(side="right")

        # 字段区可滚动：每字段三行说明，字段一多必然超过屏幕。
        # canvas + 内嵌 frame，滚动条按需出现；鼠标滚轮只在指针进入时接管，
        # 离开就解绑 —— 否则会影响其它窗口的滚动。
        outer = ttk.Frame(frm)
        outer.pack(side="top", fill="both", expand=True)
        canvas = tk.Canvas(outer, highlightthickness=0, bd=0,
                           background=C_BG, height=520)
        vsb = ttk.Scrollbar(outer, orient="vertical", command=canvas.yview)
        canvas.configure(yscrollcommand=vsb.set)
        vsb.pack(side="right", fill="y")
        canvas.pack(side="left", fill="both", expand=True)
        card = ttk.Frame(canvas, style="Card.TFrame", padding=12)
        _win_id = canvas.create_window((0, 0), window=card, anchor="nw")

        def _card_cfg(_e=None):
            canvas.configure(scrollregion=canvas.bbox("all"))

        def _canvas_cfg(e):
            canvas.itemconfigure(_win_id, width=e.width)

        def _wheel(e):
            canvas.yview_scroll(-1 if e.delta > 0 else 1, "units")

        card.bind("<Configure>", _card_cfg)
        canvas.bind("<Configure>", _canvas_cfg)
        canvas.bind("<Enter>", lambda _e: canvas.bind_all("<MouseWheel>", _wheel))
        canvas.bind("<Leave>", lambda _e: canvas.unbind_all("<MouseWheel>"))

        self.vars = {}
        r = 0
        # 字段取各段的**并集**。批量改时某个字段可能只在部分段合法
        # （如 websockets 仅 codex、rebuild-mid-system-message 仅 claude），
        # 这种字段要标注出来，否则用户以为它会对所有段生效。
        self.recs = {}
        for name, label, kind, hint, blank, rec, why in self._field_specs(secs, self._property_schema):
            applicable = [s for s in secs
                          if name in self._property_schema['fields'].get(s, set())]
            if self.multi and len(applicable) < len(secs):
                hint = (hint + "（仅 "
                        + "、".join(dict(SECTION_ORDER).get(s, s)
                                    for s in applicable) + "）")
            self.recs[name] = (kind, rec)
            # 三行说明：做什么 / 留空会怎样 / 推荐什么、为什么。
            # 没有这三行用户就是面对一张空白表，根本不知道要不要填。
            boolean = kind in ("pointer-bool", "bool")
            inherit = self.INHERIT_BOOL if kind == 'pointer-bool' else self.INHERIT_DEFAULT
            recommended = (inherit if boolean else "留空") if rec is None else (
                ("true" if rec else "false") if boolean else str(rec))
            detail = (("继承 = " if boolean else "留空 = ")
                      + blank + "    ·    推荐：" + recommended
                      + "（" + why + "）")
            cur = props.get(name)
            if kind in ("pointer-bool", "bool"):
                control_kind, state, inherit = self._boolean_control_state(kind, cur)
                v = tk.StringVar(value=state)
                ttk.Label(card, text=label + "：", style="Card.TLabel").grid(
                    row=r, column=0, sticky="w", pady=(0, 2))
                ttk.Combobox(card, textvariable=v, state="readonly", width=24,
                             values=(inherit, "true", "false")).grid(
                    row=r, column=1, sticky="we", pady=(0, 2))
                ttk.Label(card, text=hint, style="CardMuted.TLabel").grid(
                    row=r + 1, column=0, columnspan=2, sticky="w")
                ttk.Label(card, text=detail, style="CardMuted.TLabel",
                          wraplength=560, justify="left").grid(
                    row=r + 2, column=0, columnspan=2, sticky="w", pady=(0, 8))
                self.vars[name] = (control_kind, v)
                r += 3
                continue
            ttk.Label(card, text=label + "：", style="Card.TLabel").grid(
                row=r, column=0, sticky="w", pady=(0, 2))
            if kind == "list":
                shown = ",".join(str(x) for x in cur) if cur else ""
            else:
                shown = "" if cur in (None, "") else str(cur)
            v = tk.StringVar(value=shown)
            ttk.Entry(card, textvariable=v, width=40).grid(
                row=r, column=1, sticky="we", pady=(0, 2))
            ttk.Label(card, text=hint, style="CardMuted.TLabel").grid(
                row=r + 1, column=1, sticky="w")
            ttk.Label(card, text=detail, style="CardMuted.TLabel",
                      wraplength=460, justify="left").grid(
                row=r + 2, column=1, sticky="w", pady=(0, 8))
            self.vars[name] = (kind, v)
            r += 3
        card.columnconfigure(1, weight=1)

        fit_dialog(self, min_w=620, shrink=())
    def _clear(self):
        for kind, v in self.vars.values():
            v.set(PropertyDialog.INHERIT_BOOL if kind == "pointer-bool"
                  else PropertyDialog.INHERIT_DEFAULT if kind == 'default-bool'
                  else (False if kind == "bool" else ""))

    def _fill_recommended(self):
        """
        恢复推荐状态。

        指针布尔恢复“继承全局”，普通布尔恢复“继承默认”，保存时移除覆盖。
        其余输入框恢复推荐值，未给推荐值时清空。
        """
        filled, cleared = [], []
        for name, (kind, v) in self.vars.items():
            rk, rec = self.recs.get(name, (kind, None))
            if rec is None:
                before = v.get()
                v.set(PropertyDialog.INHERIT_BOOL if kind == "pointer-bool"
                      else PropertyDialog.INHERIT_DEFAULT if kind == 'default-bool'
                      else (False if kind == "bool" else ""))
                if before not in (False, "", PropertyDialog.INHERIT_BOOL, PropertyDialog.INHERIT_DEFAULT):
                    cleared.append(name)
                continue
            v.set(("true" if rec else "false") if kind in ("pointer-bool", 'default-bool')
                  else (bool(rec) if kind == "bool" else str(rec)))
            filled.append(name)

        lines = []
        if filled:
            lines.append("已填（检测有依据）：" + "、".join(filled))
        if cleared:
            lines.append("已恢复默认 / 继承：" + "、".join(cleared))
        if not lines:
            lines.append("所有字段都已是推荐状态。")
        lines.append("")
        lines.append("三态开关已恢复对应的默认 / 全局继承，保存时删除覆盖。")
        lines.append("true/false 会明确保存，不把未操作的默认状态误写成 false。")
        messagebox.showinfo("已按推荐设置", chr(10).join(lines), parent=self)

    def _ok(self):
        current_schema = None
        initial_schema = getattr(self, '_property_schema', None)
        if initial_schema is not None:
            current_schema = _property_schema_snapshot(self.sections, key_entry=getattr(self, 'key_entry', False))
            old_types = initial_schema['types']
            new_types = current_schema['types']
            allowed = set().union(*(current_schema['fields'].get(section, set()) for section in self.sections))
            changed = current_schema['runtime_error'] or any(
                name not in allowed or
                {section: old_types.get(section, {}).get(name) for section in self.sections
                 if name in initial_schema['fields'].get(section, ())}
                != {section: new_types.get(section, {}).get(name) for section in self.sections
                    if name in current_schema['fields'].get(section, ())}
                for name in self.vars)
            if changed:
                messagebox.showwarning('运行文件能力已变化', '参数表或运行文件校验已变化，请重新打开属性窗口后编辑。', parent=self)
                return
        original = copy.deepcopy(getattr(self, "_original_props", {}))
        out = {key: value for key, value in original.items() if key not in self.vars}
        for name, (kind, v) in self.vars.items():
            if kind in ("pointer-bool", 'default-bool'):
                state = v.get().strip()
                inherit = PropertyDialog.INHERIT_BOOL if kind == 'pointer-bool' else PropertyDialog.INHERIT_DEFAULT
                if state in ("", inherit):
                    continue
                if state not in ("true", "false"):
                    messagebox.showwarning("格式不对", "布尔开关请选择对应继承项、true 或 false。", parent=self)
                    return
                out[name] = state == "true"
                continue
            if kind == "bool":
                if v.get() or name in original:
                    out[name] = bool(v.get())
                continue
            s = v.get().strip()
            if not s:
                continue
            if kind == "int":
                try:
                    out[name] = int(s)
                except ValueError:
                    messagebox.showwarning("格式不对", f"{name} 要填整数。", parent=self)
                    return
            elif kind == "list":
                out[name] = [x.strip() for x in s.split(",") if x.strip()]
            else:
                out[name] = s
        # 批量改：剔掉在本站这些段里全都不合法的字段，免得写进声明后
        # 被核心的 load_sites 逐个警告（那些警告看着像出错，其实只是不适用）。
        if self.multi and out:
            ok = set()
            for _s in self.sections:
                ok |= set((current_schema['fields'] if current_schema is not None else core.SECTION_FIELDS).get(_s, set()))
            dropped = sorted(k for k in out if k in self.vars and k not in ok)
            if dropped:
                out = {k: v for k, v in out.items() if k not in dropped}
                names = "、".join(dropped)
                if not out:
                    messagebox.showwarning(
                        "这些字段都不适用",
                        "你填的字段（" + names + "）在你选中的段里都不合法，已全部忽略。",
                        parent=self)
                    return
                messagebox.showinfo(
                    "部分字段已忽略",
                    "这些字段在你选中的段里不合法，已忽略：" + names,
                    parent=self)
        self.result = out
        self.destroy()


class DenyListDialog(tk.Toplevel):
    """
    禁探黑名单管理。内置三个只读（用户点名的，不可移除），自定义可增删。

    entries：自定义名单里认得出的主机（调用方从声明文件的条目算出；不给时退回 probe
             模块内存里的那一份）。
    unknown：声明文件里认不出是哪个站的条目（原文）。照样放进文本框并标明要改写：
             不放进来，使用者看不到它，点一次保存它就从文件里消失了。认不出的行在
             改写或删掉之前保存不了（见 _ok）。
    """

    def __init__(self, master, entries=None, unknown=()):
        super().__init__(master)
        self.title("管理禁探黑名单")
        self.result = None
        self.transient(master)
        self.grab_set()

        frm = ttk.Frame(self, padding=14)
        frm.pack(fill="both", expand=True)
        ttk.Label(frm, text="禁探黑名单", style="Title.TLabel").pack(anchor="w")
        ttk.Label(frm,
                  text="名单里的站永远不会被检测 —— 开关、命令行都无效。\n"
                       "内置三个是用户点名的，不可移除；自定义的可以随意增删。",
                  style="Muted.TLabel", justify="left").pack(anchor="w", pady=(2, 10))

        builtin = ttk.LabelFrame(frm, text="  内置（不可移除）  ", padding=(10, 6))
        builtin.pack(fill="x", pady=(0, 10))
        d = probe.deny_list() if probe is not None else {"builtin": sorted(PROBE_DENY),
                                                        "extra": []}
        for h in d["builtin"]:
            ttk.Label(builtin, text=f"×  {h}", font=FONT).pack(anchor="w")

        ttk.Label(frm, text="自定义禁探（每行一个主机名，支持粘贴 URL）",
                  font=FONT).pack(anchor="w")
        ttk.Label(frm, text="例：example.com 或 https://example.com/v1",
                  style="Muted.TLabel").pack(anchor="w", pady=(2, 4))
        shown = self.prefill_lines(entries, unknown)
        unknown = [str(item) for item in unknown]
        if unknown:
            ttk.Label(frm, style="Muted.TLabel", foreground=C_WARN, justify="left", wraplength=520,
                      text="⚠ 文本框最后 %d 行来自声明文件，但认不出是哪个站（不是主机名或网址）：" % len(unknown)
                           + "、".join(unknown[:6]) + ("……" if len(unknown) > 6 else "") + chr(10)
                           + "它们现在拦不住任何站，而且只要还在名单里，生成时就不发任何检测请求。" + chr(10)
                           + "请把它们改写成主机名（如 example.com，子域名自动包含，不要写 * 通配符），"
                             "不需要的就删掉那一行，然后保存。").pack(anchor="w", pady=(0, 4))
        self.txt = tk.Text(frm, font=("Consolas", 10), height=10)
        self.txt.pack(fill="both", expand=True)
        self.txt.insert("1.0", "\n".join(shown))

        btns = ttk.Frame(frm)
        btns.pack(fill="x", pady=(10, 0))
        ttk.Button(btns, text="取消", command=self.destroy).pack(side="right",
                                                                padx=(8, 0))
        ttk.Button(btns, text="保存黑名单", command=self._ok,
                   style="Accent.TButton").pack(side="right")

        fit_dialog(self, min_w=560, shrink=(self.txt,))

    @staticmethod
    def prefill_lines(entries=None, unknown=()):
        """文本框里预先填的行：认得出的主机在前，认不出的原文跟在最后（一行都不能少）。"""
        if entries is None:
            entries = probe.deny_list()["extra"] if probe is not None else []
        return [str(item) for item in entries] + [str(item) for item in unknown]

    def _ok(self):
        out = []
        unknown = []
        for line in self.txt.get("1.0", "end").splitlines():
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            h = (probe.normalize_host(s) if probe is not None
                 else s.lower().split("://")[-1].split("/")[0])
            if h:
                out.append(h)
            else:
                unknown.append(s)
        if unknown:
            # 认不出来的行不能悄悄丢掉：用户以为这个站已经禁了，实际名单里没有它。
            # 留在对话框里让用户改，改对之前不保存。
            messagebox.showwarning(
                "有几行认不出来",
                "下面这些行不是主机名或网址，没法加入黑名单：" + chr(10) + chr(10)
                + chr(10).join("  · " + s for s in unknown[:10])
                + chr(10) + chr(10)
                + "请改成主机名（如 example.com，子域名自动包含，不要写 * 通配符）"
                  "或完整网址后再保存。",
                parent=self)
            return
        # 内置的不可移除，静默剔除重复项
        self.result = [h for h in out if h not in PROBE_DENY]
        self.destroy()


class ModelPickerDialog(tk.Toplevel):
    """模型库：从线上权威目录勾选模型，避免手打名字出错。"""

    def __init__(self, master, section, existing=None):
        super().__init__(master)
        self.title("从模型库选择")
        self.result = None
        self.section = section
        self.existing = set(existing or set())
        self.transient(master)
        self.grab_set()

        frm = ttk.Frame(self, padding=14)
        frm.pack(fill="both", expand=True)
        ttk.Label(frm, text="从模型库选择", style="Title.TLabel").pack(anchor="w")
        ttk.Label(frm, text="列表来自线上权威目录（与工具生成配置时用的是同一份）。"
                            "搜索后勾选，一次加多个。",
                  style="Muted.TLabel").pack(anchor="w", pady=(2, 8))

        bar = ttk.Frame(frm)
        bar.pack(fill="x", pady=(0, 8))
        ttk.Label(bar, text="搜索：", font=FONT).pack(side="left")
        self.q_var = tk.StringVar()
        e = ttk.Entry(bar, textvariable=self.q_var, width=30)
        e.pack(side="left", padx=(0, 8))
        self.q_var.trace_add("write", lambda *a: self._fill())
        ttk.Button(bar, text="全选当前", command=self._sel_all).pack(side="left", padx=(0, 4))
        ttk.Button(bar, text="清空选择", command=self._clear_sel).pack(side="left")

        card = ttk.Frame(frm, style="Card.TFrame", padding=1)
        card.pack(fill="both", expand=True)
        self.tree = ttk.Treeview(card, columns=("pick", "name", "note"),
                                 show="headings", selectmode="extended")
        self.tree.heading("pick", text="选")
        self.tree.heading("name", text="模型名")
        self.tree.heading("note", text="说明")
        self.tree.column("pick", width=44, minwidth=40, anchor="center", stretch=False)
        self.tree.column("name", width=300, minwidth=170, anchor="w", stretch=True)
        self.tree.column("note", width=300, minwidth=130, anchor="w", stretch=True)
        self.tree.tag_configure("odd", background=C_ROW_ALT)
        self.tree.tag_configure("have", foreground=C_MUTED)
        vs = ttk.Scrollbar(card, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=vs.set)
        self.tree.pack(side="left", fill="both", expand=True)
        vs.pack(side="left", fill="y")
        self.tree.bind("<Button-1>", self._on_click)
        self.tree.bind("<space>", lambda e: self._toggle_sel())

        self.status = ttk.Label(frm, text="", style="Muted.TLabel")
        self.status.pack(anchor="w", pady=(8, 0))
        btns = ttk.Frame(frm)
        btns.pack(fill="x", pady=(8, 0))
        ttk.Button(btns, text="取消", command=self.destroy).pack(side="right", padx=(8, 0))
        ttk.Button(btns, text="添加选中的", command=self._ok,
                   style="Accent.TButton").pack(side="right")

        self.all_items = self._load_items()
        self.picked = set()
        self._fill()
        e.focus_set()

        fit_dialog(self, min_w=760, shrink=(self.tree,))
    def _load_items(self):
        """
        从线上目录取该段可用的模型清单。取不到就给个空表并说明。

        三类来源都列出来，各自标注，用户能分清：
          「已在该站」  该站现在就配了它
          「三段入选」  按产品线三段式算出来、本次会自动写入的
          「官方源新增」官方项目里有、主目录还没收录的（不自动注入，手动勾才进）
          （无标注）    目录里有但被三段式挤出去的老型号
                        —— 用户 2026-10-14 确认：gemini-2.5-pro 这种被抛弃的，
                        实在要用时通过这里手动添加
        """
        try:
            cat = core.fetch_catalog(None, offline=False)
        except Exception:  # noqa: BLE001
            try:
                cat = core.fetch_catalog(
                    os.path.join(core.program_dir(), "models-cache.json"), offline=True)
            except Exception:  # noqa: BLE001
                return []
        kind = core.SECTION_KIND.get(self.section, "claude")

        # 本次会自动写入的（三段式结果），用于标注
        tiered: set[str] = set()
        try:
            if kind == "openai":
                tiered = set(core.select_openai_models(cat))
            else:
                tiered = set(core.select_models(cat, kind))
        except Exception:  # noqa: BLE001
            pass

        ids: list[str] = []
        if kind == "openai":
            for fam in core.OPENAI_FAMILIES:
                try:
                    ids.extend(core.catalog_kind_ids(cat, fam))
                except Exception:  # noqa: BLE001
                    pass
        else:
            try:
                ids = core.catalog_kind_ids(cat, kind)
            except Exception:  # noqa: BLE001
                ids = []

        # 官方厂商源里有、主目录没有的候选
        vendor_new: set[str] = set()
        try:
            cand = core.vendor_candidates(cat)
            if kind == "openai":
                for v in cand.values():
                    vendor_new.update(v)
            else:
                vendor_new.update(cand.get(kind) or ())
        except Exception:  # noqa: BLE001
            pass
        ids.extend(vendor_new)

        out = []
        for i in sorted(set(ids)):
            if kind == "openai" and not core.is_allowed_openai_model(i):
                continue
            if i in self.existing:
                note = "已在该站"
            elif i in vendor_new:
                note = "官方源新增"
            elif i in tiered:
                note = "当前入选"
            else:
                note = ""
            out.append((i, note))
        return out

    def _fill(self):
        q = self.q_var.get().strip().lower()
        self.tree.delete(*self.tree.get_children())
        n = 0
        for name, note in self.all_items:
            if q and q not in name.lower():
                continue
            mark = "[√]" if name in self.picked else "[  ]"
            tags = []
            if note:
                tags.append("have")
            if n % 2:
                tags.append("odd")
            self.tree.insert("", "end", iid=name, tags=tuple(tags),
                             values=(mark, name, note))
            n += 1
        self.status.configure(
            text=f"共 {len(self.all_items)} 个可选，当前显示 {n} 个，已选 {len(self.picked)} 个")

    def _on_click(self, event):
        if self.tree.identify_region(event.x, event.y) != "cell":
            return
        row = self.tree.identify_row(event.y)
        if not row:
            return
        if self.tree.identify_column(event.x) == "#1":
            self._toggle(row)
            return "break"
        return None

    def _toggle(self, name):
        if name in self.picked:
            self.picked.discard(name)
        else:
            self.picked.add(name)
        self.tree.set(name, "pick", "[√]" if name in self.picked else "[  ]")
        self.status.configure(
            text=f"共 {len(self.all_items)} 个可选，已选 {len(self.picked)} 个")

    def _toggle_sel(self):
        for row in self.tree.selection():
            self._toggle(row)

    def _sel_all(self):
        for row in self.tree.get_children():
            self.picked.add(row)
            self.tree.set(row, "pick", "[√]")
        self.status.configure(
            text=f"共 {len(self.all_items)} 个可选，已选 {len(self.picked)} 个")

    def _clear_sel(self):
        self.picked.clear()
        for row in self.tree.get_children():
            self.tree.set(row, "pick", "[  ]")
        self.status.configure(
            text=f"共 {len(self.all_items)} 个可选，已选 0 个")

    def _ok(self):
        self.result = sorted(self.picked)
        self.destroy()


def check_config_health(accounts, sites, config_snapshot):
    """
    配置体检：只看不改，列出值得注意的问题。

    这是图形界面比命令行强的地方 —— 命令行只告诉你「这次要改什么」，
    体检查的是「你现在的配置整体有没有隐患」。返回 [(级别, 文本)]，
    级别取 'err' / 'warn' / 'info'。
    """
    out = []
    hosts = {}
    for r in accounts:
        h = r["url"].strip().split("://")[-1].split("/")[0].lower()
        if not h:
            out.append(("err", f"有账号的上游地址为空或格式不对：{r['url']!r}"))
            continue
        hosts.setdefault(h, []).append(r)

    # 1) 同一把密钥指向多个站（工具会拒绝，用户可能不知道）
    bykey = {}
    for h, rows in hosts.items():
        for r in rows:
            bykey.setdefault(r["key"], set()).add(h)
    for k, hs in bykey.items():
        if len(hs) > 1:
            out.append(("warn",
                        f"密钥 …{k[-6:]} 在 {len(hs)} 个不同上游出现："
                        + "、".join(sorted(hs))
                        + "（生成时会被判为写错而跳过）"))

    # 1b) 未声明段会被自动补齐 —— 这件事必须在生成前说清楚。
    # 用户看不到它，就会把「生成后模型变多」当成工具的 bug。
    try:
        pm = plan_models()
    except Exception:  # noqa: BLE001
        pm = {}
    if pm:
        decl_by_host = {s["host"]: (s.get("sections") or {})
                        for s in (sites or []) if s.get("host")}
        grow = []
        for h, secs in (config_snapshot or {}).items():
            for sec, label in SECTION_ORDER:
                have = list((secs.get(sec) or {}).get("models") or ())
                if not have:
                    continue
                d = decl_by_host.get(h, {}).get(sec)
                if d is not None and d.get("mode") and d.get("mode") != MODE_AUTO:
                    continue       # 已显式声明，不走补齐
                pv = write_preview(sec, h, have, mode=None, declared=[],
                                   openai_site_exists=(
                                       sec == "openai-compatibility" and bool(have)))
                if pv is not None and pv.applies and len(pv.models) > len(have):
                    grow.append((h, label, len(have), len(pv.models)))
        if grow:
            grow.sort(key=lambda x: x[3] - x[2], reverse=True)
            out.append((
                "info",
                ("有 %d 个段没有显式声明，生成时会按**最新、次最新系列更新模型**，"
                 "并保留仍入选型号的别名与附加参数。模型数增加最多的几个："
                 % len(grow))
                + "；".join(f"{h} / {lb} {a}→{b}" for h, lb, a, b in grow[:6])
                + ("… 其余 %d 个段" % (len(grow) - 6) if len(grow) > 6 else "")
                + "。不想被补齐就在「站点模型」页把那一段显式选成"
                  "「这个站只提供下面这些模型」。"))

    # 2) 账号表里有站，但配置里没有（新站），或配置里有站但账号表没有
    cfg_hosts = set(config_snapshot or {})
    for h in sorted(set(hosts) - cfg_hosts):
        out.append(("info", f"{h} 是新增站（现有 config.yaml 里没有），首次生成会全新建条目"))
    for h in sorted(cfg_hosts - set(hosts)):
        out.append(("info", f"{h} 在现有配置里，但账号表里没有 —— 生成后它仍会保留"))

    # 3) 声明了「只提供这些模型」但一个都没填 = 该站不提供这一类型，生成时跳过该类型账号
    for s in sites:
        for sec, b in (s.get("sections") or {}).items():
            if b.get("mode") == "replace" and not b.get("models"):
                out.append(("info",
                            f"{s['host']} / {sec} 的模型清单为空，按「该站不提供这一类型」处理："
                            "生成时跳过该类型账号；现有配置里若还有该类型条目，生成会提示先删除"))

    # 4) 模型名可疑：含空格、含中文标点、全角字符
    bad_chars = set(" ，。、；：（）【】！？")
    for s in sites:
        for sec, b in (s.get("sections") or {}).items():
            for m in (b.get("models") or []):
                n = m.get("name", "")
                if not n:
                    out.append(("err", f"{s['host']} / {sec} 有一个模型没填名字"))
                    continue
                if any(c in bad_chars for c in n):
                    out.append(("err", f"模型名 {n!r} 含空格或中文标点，写进配置会出错"))
                if any(ord(c) > 127 for c in n):
                    out.append(("warn", f"模型名 {n!r} 含非 ASCII 字符，确认是否手误"))

    # 5) 声明了但账号表没有该站（声明不会生效）
    # 现有配置里已有该站条目时，声明照样作用于这些既有条目（与生成器
    # check_sites_against_accounts 同口径），只提示“本次未带账号”，不算无效。
    cfg_hosts = {str(h).lower() for h in (config_snapshot or {})}
    for s in sites:
        if s["host"] in hosts:
            continue
        if str(s["host"]).lower() in cfg_hosts:
            out.append(("info",
                        f"{s['host']} 本次账号表没有它的账号，站点声明作用于现有配置里的条目"))
        else:
            out.append(("warn",
                        f"{s['host']} 有站点声明，但账号表里没有它的账号 —— 声明不会生效"))

    if not out:
        out.append(("info", "没发现问题。账号、站点声明、模型名都对得上。"))
    return out


def diff_summary(before_hosts, accounts, sites, cfg_path):
    """
    生成前差异预览：拿「现有配置里的模型」与「将要写出的模型」比。

    覆盖范围必须是**配置里的全部上游**，不只是已声明的那几个 ——
    未声明的段生成时同样会被改（保留现有 + 补齐标准模型），
    原先只遍历 sites，实测漏报：真实生成会更新 70 个条目涉及 6 个站，
    差异预览只显示 1 行。

    每段写出什么一律调 write_preview()（底层是 core.preview_write），
    不再按「声明清单差集」自己算 —— 那样会忽略 mode、忽略别名派生。
    """
    lines = []
    by_host = {}
    for s in sites:
        if s.get("host"):
            by_host[s["host"]] = s

    hosts = sorted(set(before_hosts or {}) | set(by_host))
    pm = plan_models()
    if not pm:
        return ["读不到模型目录 models-cache.json，无法算差异。"]

    n_sec = 0
    for h in hosts:
        site = by_host.get(h)
        for sec, label in SECTION_ORDER:
            old_names = config_models_for(before_hosts, h, sec)
            decl = ((site or {}).get("sections") or {}).get(sec)
            # 配置里没有这段、也没声明 -> 这段与本次生成无关
            if not old_names and decl is None:
                continue
            mode = None
            declared_names = []
            if decl is not None:
                m = decl.get("mode")
                if m and m != MODE_AUTO:
                    mode = m
                declared_names = [x.get("name") for x in (decl.get("models") or [])
                                  if isinstance(x, dict) and x.get("name")]
            pv = write_preview(sec, h, old_names, mode=mode,
                               declared=declared_names,
                               openai_site_exists=(sec == "openai-compatibility"
                                                   and bool(old_names)))
            if pv is None:
                continue
            n_sec += 1
            if not pv.applies:
                continue
            old = set(old_names)
            new = set(pv.models)
            added = sorted(new - old)
            removed = sorted(old - new)
            if not old and new:
                lines.append(f"{h} / {label}：新增 {len(new)} 个模型"
                             f"（{', '.join(sorted(new)[:3])}"
                             + ("…" if len(new) > 3 else "") + "）")
            elif added or removed:
                bits = []
                if added:
                    bits.append(f"加 {len(added)} 个（{', '.join(added[:3])}"
                                + ("…" if len(added) > 3 else "") + "）")
                if removed:
                    bits.append(f"去掉 {len(removed)} 个（{', '.join(removed[:3])}"
                                + ("…" if len(removed) > 3 else "") + "）")
                tag = "（未声明，自动补齐）" if mode is None else ""
                lines.append(f"{h} / {label}{tag}：" + "；".join(bits))

            # 属性变化也报出来
            old_p = config_props_for(before_hosts, h, sec)
            new_p = (decl or {}).get("props") or {}
            for k, v in new_p.items():
                if old_p.get(k) != v:
                    lines.append(f"{h} / {label}：{k}  {old_p.get(k, '（无）')} → {v}")

    if not lines:
        lines.append(f"检查了 {n_sec} 个段，模型与属性都已和工具算出的权威值一致，"
                     "生成不会改动模型清单。")
        lines.append("（账号表里的新 Key 仍会被加进去 —— 那不算模型变化。）")
    else:
        lines.insert(0, f"共检查 {n_sec} 个段，下面 {len(lines)} 处会变：")
    return lines


def simpledialog_ask(parent, title, prompt):
    """简易单行输入框。"""
    from tkinter import simpledialog
    return simpledialog.askstring(title, prompt, parent=parent)


# ---------------------------------------------------------------------------
# 页签 3：生成
# ---------------------------------------------------------------------------

class _QueueLog(io.TextIOBase):
    """
    把 core 的 print() 实时送进队列的伪文件对象。

    为什么不能再用 io.StringIO：那样日志全攒在内存里，core.main() 返回前
    界面一个字都看不到（用户实测「运行记录没有任何显示」）。
    core 的 log() 是 print(..., flush=True)，所以 write() 会被逐行调用。

    同时把内容累积进 self.text —— 调用方仍要拿全文判断「无需改动」等。
    """

    def __init__(self, q: "queue.Queue"):
        super().__init__()
        self.q = q
        self.text = []

    def write(self, s: str) -> int:
        if s:
            self.text.append(s)
            self.q.put(("log", s))
        return len(s)

    def flush(self) -> None:
        pass

    def getvalue(self) -> str:
        return "".join(self.text)


class ScrollHost(ttk.Frame):
    """Vertical-scroll host for a tall tab (GenerateTab)."""
    def __init__(self, master):
        super().__init__(master)
        self.canvas = tk.Canvas(self, borderwidth=0, highlightthickness=0)
        self.vsb = ttk.Scrollbar(self, orient="vertical", command=self.canvas.yview)
        self.canvas.configure(yscrollcommand=self.vsb.set)
        self.canvas.pack(side="left", fill="both", expand=True)
        self.vsb.pack(side="right", fill="y")
        self.inner = ttk.Frame(self.canvas)
        self.window = self.canvas.create_window((0, 0), window=self.inner, anchor="nw")
        self.inner.bind("<Configure>", lambda _e: self.canvas.configure(scrollregion=self.canvas.bbox("all")))
        self.canvas.bind("<Configure>", lambda e: self.canvas.itemconfigure(self.window, width=e.width))

        def wheel(event):
            try:
                self.canvas.yview_scroll(int(-1 * (event.delta / 120)), "units")
            except Exception:
                pass
        self.canvas.bind_all("<MouseWheel>", wheel, add="+")


class GenerateTab(ttk.Frame):
    def __init__(self, master, app):
        super().__init__(master, padding=12)
        self.app = app

        ttk.Label(self, text="生成配置", font=FONT_TITLE).pack(anchor="w")
        ttk.Label(self,
                  text=("点下面的按钮，工具会读上面的账号和模型，算出配置。\n"
                        "默认写到 out\\config.new.yaml，源文件 config.yaml 不动；"
                        "官方服务器为 out\\config.official.yaml，"
                        "V8 输入或勾选 V8 时为 out\\config.official.v8.yaml。\n"
                        "“只新增上游”是独立模式：只补原配置没有的上游，旧条目原文保留，"
                        "另写 out\\config.official.add-only.yaml（V8 为 out\\config.official.add-only.v8.yaml）。"),
                  font=FONT_SMALL, foreground="#555", justify="left").pack(anchor="w", pady=(2, 8))

        opt = ttk.LabelFrame(self, text="选项", padding=8)
        opt.pack(fill="x", pady=(0, 6))
        self.derive_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(opt, text="自动推算模型参数（上下文长度、兼容模式）",
                        variable=self.derive_var).pack(anchor="w")
        ttk.Label(opt, text="勾选后，没填上下文长度的自定义模型会自动按官方同族模型推算。",
                  font=FONT_SMALL, foreground="#666").pack(anchor="w", padx=(20, 0))
        self.offline_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(opt, text="不联网（用上次缓存）",
                        variable=self.offline_var).pack(anchor="w", pady=(4, 0))
        self.official_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(opt, text="生成服务器配置（官方 CLIProxyAPI 镜像）",
                        variable=self.official_var,
                        command=self._toggle_policy).pack(anchor="w")
        ttk.Label(opt, text="勾选后不写 native-* 等本机专用字段，自动补齐首字前心跳、会话粘性、"
                            "冷却持久化，输出 out\\config.official.yaml；"
                            "V8 输入或勾选 V8 时输出 out\\config.official.v8.yaml。",
                  font=FONT_SMALL, foreground="#666").pack(anchor="w", padx=(20, 0))
        self.v8_export_var = tk.BooleanVar(value=config_is_v8())
        self.v8_export_check = ttk.Checkbutton(
            opt, text="输出 CLIProxyAPI 最新 V8 配置布局（联网读取官方发布转换规则）",
            variable=self.v8_export_var,
            command=self._refresh_output_hint,
        )
        self.v8_export_check.pack(anchor="w", padx=(20, 0), pady=(2, 0))

        # --- 服务器运行策略（只在“生成服务器配置”时生效；默认值就是推荐值）---
        self.policy_box = ttk.Frame(opt)
        self.policy_box.pack(fill="x", padx=(20, 0), pady=(2, 4))
        self.affinity_var = tk.BooleanVar(value=True)
        self.ttl_var = tk.StringVar(value="")
        self.cooldown_var = tk.StringVar(value="300")
        self.keep_debug_var = tk.BooleanVar(value=False)
        self.no_policy_var = tk.BooleanVar(value=False)
        self._policy_widgets = []
        prow1 = ttk.Frame(self.policy_box)
        prow1.pack(fill="x")
        w = ttk.Checkbutton(prow1, text="会话粘性（Codex 多轮对话必须开）", variable=self.affinity_var)
        w.pack(side="left")
        self._policy_widgets.append(w)
        ttk.Label(prow1, text="有效期", font=FONT).pack(side="left", padx=(14, 4))
        w = ttk.Entry(prow1, textvariable=self.ttl_var, width=8, font=FONT)
        w.pack(side="left")
        self._policy_widgets.append(w)
        ttk.Label(prow1, text="如 30m、2h；留空 = 自定义值不动，缺失或旧默认 1h 写 24h",
                  font=FONT_SMALL, foreground="#666").pack(side="left", padx=(6, 0))
        prow2 = ttk.Frame(self.policy_box)
        prow2.pack(fill="x", pady=(2, 0))
        ttk.Label(prow2, text="冷却下限（秒）", font=FONT).pack(side="left")
        w = ttk.Spinbox(prow2, from_=0, to=86400, increment=30, textvariable=self.cooldown_var,
                        width=7, font=FONT)
        w.pack(side="left", padx=(4, 0))
        self._policy_widgets.append(w)
        ttk.Label(prow2, text="低于此值的冷却会抬到此值；0 = 不改",
                  font=FONT_SMALL, foreground="#666").pack(side="left", padx=(6, 0))
        w = ttk.Checkbutton(prow2, text="保留原 debug 值", variable=self.keep_debug_var)
        w.pack(side="left", padx=(14, 0))
        self._policy_widgets.append(w)
        # 冷却状态落盘：默认开。服务器上的 CPA 会随镜像自动更新而重启，关掉后每次重启
        # 都会把已知坏凭证重新撞一遍。
        self.save_cooldown_var = tk.BooleanVar(value=True)
        prow2b = ttk.Frame(self.policy_box)
        prow2b.pack(fill="x", pady=(2, 0))
        w = ttk.Checkbutton(prow2b, text="重启后保留冷却名单（推荐）", variable=self.save_cooldown_var)
        w.pack(side="left")
        self._policy_widgets.append(w)
        ttk.Label(prow2b, text="镜像自动更新重启后不再重新撞已知坏凭证；改过 key/地址/请求头的凭证旧冷却自动作废",
                  font=FONT_SMALL, foreground="#666").pack(side="left", padx=(6, 0))
        prow3 = ttk.Frame(self.policy_box)
        prow3.pack(fill="x", pady=(2, 0))
        self._no_policy_check = ttk.Checkbutton(
            prow3, text="跳过全部运行时策略（全局参数原样保留）",
            variable=self.no_policy_var, command=self._toggle_policy)
        self._no_policy_check.pack(side="left")
        ttk.Label(self.policy_box,
                  text="换绑规则固定为 any（quota 会让临时换号后的下一轮报加密推理 400）；"
                       "子代理继承父会话账号。",
                  font=FONT_SMALL, foreground="#666").pack(anchor="w", pady=(2, 0))
        self._toggle_policy()
        self.preview_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(opt, text="只预览，不写文件（先看看会改什么）",
                        variable=self.preview_var).pack(anchor="w")

        # --- 产出位置 ---
        outbox = ttk.LabelFrame(self, text="写到哪里", padding=8)
        outbox.pack(fill="x", pady=(0, 6))
        self.inplace_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(outbox, text="直接改写 config.yaml（会先自动备份）",
                        variable=self.inplace_var,
                        command=self._toggle_inplace).pack(anchor="w")
        op = ttk.Frame(outbox)
        op.pack(fill="x", pady=(4, 0))
        ttk.Label(op, text="或指定产出路径：", font=FONT).pack(side="left")
        self.out_var = tk.StringVar(value="")
        self.out_entry = ttk.Entry(op, textvariable=self.out_var, width=48, font=FONT)
        self.out_entry.pack(side="left", padx=(0, 6))
        self.out_hint_var = tk.StringVar(value="")
        ttk.Label(op, textvariable=self.out_hint_var,
                  font=FONT_SMALL, foreground="#666").pack(side="left")
        self._refresh_output_hint()

        # --- 高级（默认折叠）---
        self.adv_open = tk.BooleanVar(value=False)
        ttk.Checkbutton(self, text="显示高级选项（一般不用动）",
                        variable=self.adv_open,
                        command=self._toggle_adv).pack(anchor="w")
        self.adv = ttk.LabelFrame(self, text="高级选项", padding=8)

        pr = ttk.Frame(self.adv)
        pr.pack(fill="x", pady=(0, 4))
        ttk.Label(pr, text="覆盖档位：", font=FONT).pack(side="left")
        ttk.Label(pr, text="Codex", font=FONT).pack(side="left")
        self.codex_pri_var = tk.StringVar()
        ttk.Entry(pr, textvariable=self.codex_pri_var, width=6, font=FONT).pack(side="left", padx=(4, 12))
        ttk.Label(pr, text="Claude", font=FONT).pack(side="left")
        self.claude_pri_var = tk.StringVar()
        ttk.Entry(pr, textvariable=self.claude_pri_var, width=6, font=FONT).pack(side="left", padx=(4, 0))
        ttk.Label(pr, text="留空 = 沿用该站现有档位", font=FONT_SMALL,
                  foreground="#666").pack(side="left", padx=(8, 0))

        ttk.Label(self.adv, text="勾上 = 跳过这个动作：", font=FONT).pack(anchor="w", pady=(6, 2))
        self.skip_vars = {}
        for key, label in (
            ("no_unsuppress", "保持全部停用上游关闭，即使本轮检测到有效模型"),
            ("no_update_existing", "不校正既有条目的参数（只加新账号，不改老的）"),
            ("no_regroup", "不合并分散的同站条目"),
            ("no_fix_base_urls", "不修正既有条目里写错的 base-url"),
            ("no_fix_comments", "不给过时注释补勘误"),
            ("no_sites", "忽略站点自定义模型声明（只用内置知识）"),
            ("no_contracts", "不抓在线参数契约（只用内置基线，可能过时）"),
            ("no_vendor_sources",
             "不抓官方厂商源（openai/codex、claude-code、gemini-api-cli）"),
        ):
            # 默认仅按本轮精确凭据与类型检测结果重新启用有效上游。
            v = tk.BooleanVar(value=False)
            self.skip_vars[key] = v
            ttk.Checkbutton(self.adv, text=label, variable=v).pack(anchor="w")

        self.preserve_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(
            self.adv,
            text="只更新勾选站点的模型；其他站点模型不变，参数按最新规则更新，顺序/注释不变（推荐，默认开启；取消勾选即全量校正）",
            variable=self.preserve_var,
        ).pack(anchor="w", pady=(6, 0))
        # 网站核对清单（site_model_inventory.json）：人打开站点模型页核对过的型号范围。
        # 只在该站模型被更新、且本次没有成功检测时使用；取消勾选 = --no-site-inventory。
        self.site_inventory_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(
            self.adv,
            text="使用网站核对清单（site_model_inventory.json）限定各站模型范围；检测成功时以检测结果为准",
            variable=self.site_inventory_var,
        ).pack(anchor="w", pady=(6, 0))
        # 勾选项变了，预览也跟着变：取消勾选后预览不再按清单算，勾回来重新读一遍。
        self.site_inventory_var.trace_add("write", lambda *_unused: (
            core.load_site_inventory_quietly() if self.site_inventory_var.get() else core.clear_site_inventory()))
        # 本轮全站实采必须绕过一日清单缓存，且网页登录过程保持可见。
        self.refresh_inventory_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(
            self.adv,
            text="生成前按清单里登记的读取配方刷新公开模型页（只读公开网页、不带密钥；禁探站不读；没登记配方的站不受影响）",
            variable=self.refresh_inventory_var,
        ).pack(anchor="w")
        self.multi_host_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(self.adv, text="允许同一把密钥指向多个上游（默认禁止，防写错）",
                        variable=self.multi_host_var).pack(anchor="w", pady=(6, 0))
        self.force_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(self.adv, text="自检不通过也强行写出（不建议）",
                        variable=self.force_var).pack(anchor="w")

        # 网站自动检查放在主面板，不能藏在折叠的高级选项里；否则窗口高度
        # 不足时勾了“高级选项”也看不到。
        self.browser_box = ttk.LabelFrame(self, text="网站自动检查（逐站）", padding=6)
        self.browser_box.pack(fill="x", pady=(6, 0))
        ttk.Label(self.browser_box, text="默认对 browser_sites.json 里的站点逐个打开；下面可限制站点。",
                  font=FONT_SMALL, foreground="#666").pack(anchor="w")
        self.browser_inventory_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(
            self.browser_box,
            text="生成前读取已配置的网页模型清单（探活站自动跳过）",
            variable=self.browser_inventory_var,
        ).pack(anchor="w")
        self.browser_login_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(
            self.browser_box,
            text="普通网页站用代表账号登录并读取完整清单，LinuxDo 专用站读取同站截图",
            variable=self.browser_login_var,
        ).pack(anchor="w")
        ttk.Label(
            self.browser_box,
            text="任一站登录或分页未核验时保留规则前证据，不生成正式配置。",
            font=FONT_SMALL, foreground="#666", wraplength=560,
        ).pack(anchor="w", padx=(18, 0))
        self.browser_headful_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(
            self.browser_box,
            text="网页采集保持浏览器窗口可见（默认开启，便于核对登录和全站页面）",
            variable=self.browser_headful_var,
        ).pack(anchor="w")
        self.browser_current_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(
            self.browser_box,
            text="浏览器抓取直接读取当前已登录的 Chrome 无痕窗口（不新建 profile）",
            variable=self.browser_current_var,
        ).pack(anchor="w")
        self.browser_hosts_var = tk.StringVar(value="")
        host_row = ttk.Frame(self.browser_box)
        host_row.pack(anchor="w", fill="x", pady=(2, 0))
        ttk.Label(host_row, text="只检查这些站（逗号分隔，留空=全部）").pack(side="left")
        ttk.Entry(host_row, textvariable=self.browser_hosts_var, width=48).pack(side="left", padx=6)
        signin_row = ttk.Frame(self.browser_box)
        signin_row.pack(anchor="w", fill="x", pady=(4, 0))
        ttk.Label(signin_row, text="登录配方").pack(side="left")
        self.checkin_site_var = tk.StringVar(value="agentrouter")
        ttk.Combobox(signin_row, textvariable=self.checkin_site_var,
                     values=list(checkin_bridge.site_ids()), state="readonly", width=16).pack(side="left", padx=6)
        self.btn_checkin = ttk.Button(signin_row, text="自动登录并读取模型", command=self._run_checkin)
        self.btn_checkin.pack(side="left")
        ttk.Button(signin_row, text="AgentRouter 单账号签到", command=self._agentrouter_daily).pack(side="left", padx=6)

        self._inventory_controls(self.browser_box)

        # --- 按钮 ---
        btns = ttk.Frame(self)
        btns.pack(fill="x", pady=(8, 6))
        self.btn_run = ttk.Button(btns, text="生成配置文件", command=self.run,
                                  style="Accent.TButton")
        self.btn_run.pack(side="left")
        self.btn_add_only = ttk.Button(btns, text="只新增上游（独立文件）",
                                       command=lambda: self.run(add_only=True))
        self.btn_add_only.pack(side="left", padx=(8, 0))
        ttk.Button(btns, text="先体检（推荐）", command=self.health_check).pack(side="left", padx=(8, 0))
        ttk.Button(btns, text="看差异", command=self.show_diff).pack(side="left", padx=(8, 0))
        self.cleanup_btn = ttk.Button(btns, text="清理 CPA 多余上游", command=self._cleanup_upstreams)
        self.cleanup_btn.pack(side="left", padx=(8, 0))
        ttk.Button(btns, text="打开产出文件夹", command=self.open_out_dir).pack(side="left", padx=(8, 0))

        # 进度区：探活要跑几十秒到几分钟，没有它用户不知道在干什么
        self.prog_frame = ttk.Frame(self)
        self.prog_frame.pack(fill="x", pady=(0, 4))
        self.prog_lbl = ttk.Label(self.prog_frame, text="", style="Muted.TLabel")
        self.prog_lbl.pack(anchor="w")
        self.prog = ttk.Progressbar(self.prog_frame, mode="determinate",
                                    maximum=100)
        self.prog.pack(fill="x", pady=(2, 0))
        self.prog_frame.pack_forget()          # 平时不占位，跑起来才显示

        # 存句柄：进度条重新 pack 时要插回它前面（见 _show_prog）
        self.log_lbl = ttk.Label(self, text="运行记录", font=FONT)
        self.log_lbl.pack(anchor="w")
        box = ttk.Frame(self)
        box.pack(fill="both", expand=True)
        self.log = tk.Text(box, font=("Consolas", 9), height=10, state="disabled",
                           background="#f7f7f7", wrap="word")
        vs = ttk.Scrollbar(box, orient="vertical", command=self.log.yview)
        self.log.configure(yscrollcommand=vs.set)
        self.log.pack(side="left", fill="both", expand=True)
        vs.pack(side="left", fill="y")

    def _cleanup_upstreams(self):
        from tkinter import simpledialog
        import cpa_upstream_cleanup as cleanup

        title = "清理 CPA 多余上游"
        source = filedialog.askopenfilename(parent=self, title="选择权威源配置",
                                            initialdir=core.program_dir(),
                                            filetypes=[("YAML", "*.yaml *.yml"), ("全部文件", "*")])
        if not source:
            return
        address = simpledialog.askstring(title, "CPA 管理站点根地址", parent=self)
        if not address:
            return
        key = os.environ.get("CPA_MANAGEMENT_KEY") or simpledialog.askstring(
            title, "CPA 管理密钥", show="*", parent=self)
        if not key:
            return
        yaml_only = messagebox.askyesnocancel(
            title, "是否仅按 YAML 及其文件引用保留上游？\n"
                   "是：删除额外的文件型账号。\n否：另选源 OAuth 目录保留已声明账号。", parent=self)
        if yaml_only is None:
            return
        auth_dir = None if yaml_only else filedialog.askdirectory(parent=self, title="选择独立源 OAuth 目录")
        if not yaml_only and not auth_dir:
            return
        try:
            client = cleanup.Management(address, key)
        except cleanup.CleanupError as exc:
            messagebox.showerror(title, str(exc), parent=self)
            return
        self.cleanup_btn.state(["disabled"])
        result = queue.Queue()

        def worker(plan=None):
            try:
                if plan is None:
                    result.put(("plan", cleanup.preview(client, source, auth_dir, yaml_only)))
                else:
                    cleanup.apply(client, source, plan, auth_dir, yaml_only)
                    result.put(("done", "已回读验证，多余上游为 0。"))
            except cleanup.CleanupError as exc:
                result.put(("error", str(exc)))
            except Exception as exc:
                result.put(("error", f"上游清理失败（{type(exc).__name__}）。请重新预演。"))

        def finish():
            try:
                status, value = result.get_nowait()
            except queue.Empty:
                self.after(100, finish)
                return
            if status == "plan":
                self.write_log("[CPA 预演] " + value.summary() + "\n")
                if (value.api_count or value.files) and messagebox.askyesno(
                        title, value.summary() + "\n是否在选定的 CPA 站点执行清理？", parent=self):
                    threading.Thread(target=worker, args=(value,), daemon=True).start()
                    self.after(100, finish)
                    return
            elif status == "error":
                messagebox.showerror(title, value, parent=self)
            else:
                self.write_log("[CPA] " + value + "\n")
            self.cleanup_btn.state(["!disabled"])

        threading.Thread(target=worker, daemon=True).start()
        self.after(100, finish)

    def _toggle_inplace(self):
        self.out_entry.configure(
            state="disabled" if self.inplace_var.get() else "normal")
        self._refresh_output_hint()

    def _refresh_output_hint(self):
        """Show the filename the CLI will actually write for the current options."""
        hint = getattr(self, "out_hint_var", None)
        if hint is None:
            return
        if self.inplace_var.get():
            if self.official_var.get() and (self.v8_export_var.get() or config_is_v8()):
                hint.set("V8 输出必须写到独立文件，不能直接改写 config.yaml")
            else:
                hint.set("将直接改写 config.yaml（会先备份）")
            return
        name = output_config_name(
            official=self.official_var.get(),
            v8_export=self.v8_export_var.get(),
            input_v8=config_is_v8(),
        )
        hint.set("留空 = " + os.path.join("out", name))

    def _toggle_policy(self):
        """服务器策略控件只在“生成服务器配置”勾选时可改；跳过全部策略时其余项置灰。"""
        official = self.official_var.get()
        self._no_policy_check.state(["!disabled"] if official else ["disabled"])
        self.v8_export_check.state(["!disabled"] if official else ["disabled"])
        editable = official and not self.no_policy_var.get()
        for widget in self._policy_widgets:
            widget.state(["!disabled"] if editable else ["disabled"])
        self._refresh_output_hint()

    def _policy_inputs_valid(self) -> bool:
        """生成前校验服务器策略输入；写错时在界面提示，不把坏参数交给生成器。"""
        if not self.official_var.get() or self.no_policy_var.get():
            return True
        ttl = self.ttl_var.get().strip()
        if ttl:
            try:
                core.affinity_ttl_arg(ttl)
            except Exception as exc:  # noqa: BLE001
                messagebox.showwarning("格式不对", str(exc), parent=self)
                return False
        cooldown = self.cooldown_var.get().strip()
        if cooldown:
            try:
                if int(cooldown) < 0:
                    raise ValueError
            except ValueError:
                messagebox.showwarning("格式不对", "冷却下限要填 0 或正整数（秒）。", parent=self)
                return False
        return True

    def _prepare_layout_choice(self, cfg):
        """Keep the V8 checkbox truthful when the source config is V8."""
        input_v8 = config_is_v8(cfg)
        if input_v8 and self.official_var.get() and not self.v8_export_var.get():
            # The CLI preserves a V8 input layout for official targets under
            # --output-format auto. Keep the checkbox, output hint and finish
            # path aligned with the file that will really be written.
            self.v8_export_var.set(True)
            self._refresh_output_hint()
        return input_v8

    def _inventory_controls(self, parent):
        self.reference_directory = tk.StringVar(self, value=str(checkin_bridge.catalog_root()))
        row = ttk.Frame(parent)
        row.pack(anchor="w", fill="x", pady=(2, 0))
        ttk.Button(row, text="选择参考项目目录", command=self._choose_reference_directory).pack(side="left")
        entry = ttk.Entry(row, textvariable=self.reference_directory, width=44, state="normal")
        entry.pack(side="left", padx=6)
        entry.bind("<Return>", lambda _event: self._apply_reference_directory())
        ttk.Button(row, text="应用目录", command=self._apply_reference_directory).pack(side="left", padx=(0, 4))
        ttk.Button(row, text="打开目录", command=self._open_reference_directory).pack(side="left")
        self.inventory_dir = Path(core.program_dir())
        self.inventory_host = tk.StringVar(self)
        self.inventory_busy = False
        row = ttk.Frame(parent)
        row.pack(anchor="w", fill="x", pady=(4, 0))
        self.inventory_combo = ttk.Combobox(row, textvariable=self.inventory_host, state="readonly",
                                            width=25, postcommand=self._refresh_inventory_hosts)
        self.inventory_combo.pack(side="left")
        self.inventory_login = ttk.Button(row, text="读取公开模型页", command=lambda: self._collect_models(False))
        self.inventory_login.pack(side="left")
        self.inventory_read = ttk.Button(row, text="读取已登录模型页", command=lambda: self._collect_models(True))
        self.inventory_read.pack(side="left", padx=4)
        self.inventory_website = ttk.Button(row, text="登录并读取网页清单",
                                           command=lambda: self._collect_models(False, login_only=True, website_catalog=True))
        self.inventory_saved = ttk.Button(row, text="已存网页清单", command=self._open_saved_inventory)
        self.inventory_saved.pack(side="left", padx=4)
        account_row = ttk.Frame(parent)
        account_row.pack(anchor="w", pady=(2, 0))
        ttk.Label(account_row, text="模型清单账号").pack(side="left")
        self.inventory_account = tk.StringVar(self, value="")
        self.inventory_account_combo = ttk.Combobox(account_row, textvariable=self.inventory_account,
                                                     state="readonly", width=29)
        self.inventory_account_combo.pack(side="left", padx=6)
        ttk.Button(account_row, text="所选密钥回执", command=lambda: self._open_saved_inventory(api=True)).pack(side="left")
        self.inventory_probe = ttk.Button(account_row, text="读取 API 模型清单", command=self._probe_selected_catalog)
        self.inventory_probe.pack(side="left", padx=4)
        self.inventory_login_choice = tk.StringVar(self, value="站点默认")
        self.inventory_login_choice_box = ttk.Combobox(account_row, textvariable=self.inventory_login_choice,
                                                      values=("站点默认", "按账号自动", "GitHub", "本站登录"), state="disabled", width=10)
        self.inventory_login_choice_box.pack(side="left", padx=4)
        self.inventory_method = tk.StringVar(self)
        ttk.Label(parent, textvariable=self.inventory_method, wraplength=560).pack(anchor="w")
        self.inventory_combo.bind("<<ComboboxSelected>>", lambda _event: self._show_login_method())
        self.inventory_login_choice_box.bind("<<ComboboxSelected>>", lambda _event: self._show_login_method())
        self.inventory_status = tk.StringVar(self)
        ttk.Label(parent, textvariable=self.inventory_status, wraplength=560).pack(anchor="w")
        self._refresh_inventory_hosts()

    def _choose_reference_directory(self):
        initial = checkin_bridge.root(self.reference_directory.get())
        chosen = filedialog.askdirectory(parent=self, title="选择 agentrouter-checkin 所在目录",
                                         initialdir=str(initial) if initial.is_dir() else core.program_dir())
        if chosen:
            if not (Path(chosen) / "agentrouter-checkin.ps1").is_file():
                messagebox.showerror("参考项目目录", "所选目录中没有 agentrouter-checkin.ps1。", parent=self)
                return
            self.reference_directory.set(str(checkin_bridge.root(chosen)))
            try:
                checkin_bridge.remember_directory("checkin", chosen)
            except OSError:
                self.inventory_status.set("本次已选择参考目录，未能保存到本机设置。")
            self._refresh_inventory_hosts()

    def _apply_reference_directory(self):
        value = self.reference_directory.get().strip().strip('"')
        if not value:
            messagebox.showerror("参考项目目录", "请填写包含 agentrouter-checkin.ps1 的目录。", parent=self)
            return
        directory = Path(value).expanduser()
        if not (directory / "agentrouter-checkin.ps1").is_file():
            messagebox.showerror("参考项目目录", "所选目录中没有 agentrouter-checkin.ps1。", parent=self)
            return
        resolved = checkin_bridge.root(directory)
        self.reference_directory.set(str(resolved))
        try:
            checkin_bridge.remember_directory("checkin", resolved)
        except OSError:
            self.inventory_status.set("目录已应用，但未能保存到本机设置。")
        self._refresh_inventory_hosts()

    def _open_reference_directory(self):
        directory = checkin_bridge.root(self.reference_directory.get())
        if not (directory / "agentrouter-checkin.ps1").is_file():
            messagebox.showerror("参考项目目录", "请先选择包含 agentrouter-checkin.ps1 的目录。", parent=self)
            return
        try:
            os.startfile(str(directory.resolve()))
        except (AttributeError, OSError):
            messagebox.showerror("参考项目目录", "未能在文件管理器中打开所选目录。", parent=self)

    def _refresh_inventory_hosts(self):
        import site_inventory
        try:
            with (self.inventory_dir / "browser_sites.json").open(encoding="utf-8-sig") as f:
                sites = json.load(f)
            if not isinstance(sites, dict):
                raise ValueError("站点清单必须是对象")
        except (OSError, ValueError):
            sites = {}
        allowed = {h.strip().lower() for h in self.browser_hosts_var.get().replace("，", ",").split(",") if h.strip()}
        directory = self.reference_directory.get()
        discovered_recipes = checkin_bridge.reference_sites(checkin_bridge.root(directory or None))
        self.reference_recipes = {host: recipe for host, recipe in discovered_recipes.items()
                                  if directory or host in sites}
        self.inventory_recipes = {h: recipe for h, recipe in sites.items() if isinstance(recipe, dict)}
        app = getattr(self, "app", None)
        rows = getattr(getattr(app, "account_tab", None), "rows", ())
        snapshot = getattr(getattr(app, "site_tab", None), "config_snapshot", {}) or {}
        urls = [r.get("url") for r in rows]
        urls.extend(entry.get("base_url") for sections in snapshot.values() for bucket in sections.values()
                    for entry in bucket.get("entries", ()))
        self.inventory_origins = site_inventory.origin_index(urls)
        self.inventory_bindings = {}
        self.inventory_legacy_bindings = {}
        def register(url, key, section):
            origin = site_inventory.site_origin(url)
            if not origin or not key or section not in core.SECTION_KIND:
                return
            try:
                base = core.normalize_base_url(url, section)
            except core.InjectorError:
                return
            records = self.inventory_bindings.setdefault(site_inventory.normalize_host(origin), {})
            binding = site_inventory.credential_model_binding(base, key, section)
            self.inventory_legacy_bindings[binding] = (site_inventory.credential_model_binding(base, key), section)
            records.setdefault(binding, f"账号 {len(records) + 1} · {core.SECTION_KIND[section]}")
        for row in rows:
            for kind in row.get("types", ()):
                register(row.get("url"), row.get("key"), core.TYPE_TO_SECTION.get(kind))
        for sections in snapshot.values():
            for section, bucket in sections.items():
                for entry in bucket.get("entries", ()):
                    register(entry.get("base_url"), entry.get("key"), section)
        ordered = dict.fromkeys([*self.reference_recipes, *self.inventory_recipes, *self.inventory_origins])
        hosts = [h for h in ordered if not allowed or h.lower() in allowed]
        self.inventory_combo.configure(values=hosts)
        if self.inventory_host.get() not in hosts:
            self.inventory_host.set(hosts[0] if hosts else "")
        self._show_login_method()
        return hosts

    def _inventory_login_method(self, host):
        reference = self.reference_recipes.get(host, {})
        if reference.get("password_login_url"):
            choice = self.inventory_login_choice.get()
            if choice == "按账号自动" and reference.get("id") == "anyrouter":
                return "auto"
            if choice == "本站登录":
                return "saved_password"
            if choice == "GitHub":
                return "passkey"
        method = self.inventory_recipes.get(host, {}).get("login_method") or reference.get("login_method")
        return str(method or "").casefold()

    def _has_registered_website_login(self, host, origin):
        import site_inventory

        recipe = self.inventory_recipes.get(host) or {}
        page = str(recipe.get("page") or "").strip()
        login_host = site_inventory.normalize_host(recipe.get("login_host") or host)
        reference = self.reference_recipes.get(login_host) or self.reference_recipes.get(host) or {}
        page_origin = site_inventory.site_origin(page)
        reference_origin = site_inventory.site_origin(str(reference.get("base_url") or ""))
        login_origin = site_inventory.site_origin(str(reference.get("login_url") or ""))
        if (not page or not self._inventory_login_method(host) or not reference
                or reference_origin != page_origin or login_origin != page_origin):
            return False
        return (site_inventory.model_page_host_allowed(host, page, recipe)
                and page_origin == site_inventory.site_origin(origin))

    def _show_login_method(self):
        host = self.inventory_host.get()
        import site_inventory
        from browser_inventory import WEBSITE_LOGIN_SITES
        origin = site_inventory.collection_origin(host, self.inventory_origins, self.inventory_recipes.get(host))
        selected_recipe = self.inventory_recipes.get(host) or {}
        login_capable = bool(selected_recipe.get("page")) and selected_recipe.get("platform_type") not in ("sub2api", "linuxdo")
        only_probe = site_inventory.probe_only(
            origin, self.inventory_dir / "browser_sites.json", for_website_login=login_capable)
        accounts = self.inventory_bindings.get(host, {})
        login_recipe = self.reference_recipes.get(host)
        if getattr(self, "_account_host", None) != host or not (login_recipe or {}).get("password_login_url"):
            self.inventory_login_choice.set("站点默认")
        probe_checks = ([probe.probe_allowed(host)] if host and probe is not None else [])
        if origin and probe is not None:
            probe_checks.append(probe.probe_allowed(origin))
        probe_denied = bool(host and (probe is None or any(not allowed for allowed, _ in probe_checks)))
        permanent_deny_only = bool(probe_checks) and all(
            allowed or reason == probe.PROBE_DENY_REASON for allowed, reason in probe_checks)
        catalog_login_exception = bool(
            probe_denied and permanent_deny_only and self._has_registered_website_login(host, origin))
        history_only = probe is not None and probe.website_history_only(
            host, origin, selected_recipe.get("login_host"), selected_recipe.get("page"), selected_recipe.get("login_url"))
        catalog_denied = history_only or (probe_denied and not catalog_login_exception)
        self.inventory_login_choice_box.configure(state="readonly" if (login_recipe or {}).get("password_login_url")
                                                  and not catalog_denied and not self.inventory_busy else "disabled")
        fallback = "公开清单或站点配方"
        choices = [fallback, *accounts.values()]
        self.inventory_account_combo.configure(values=choices, state="readonly" if accounts or login_capable else "disabled")
        if getattr(self, "_account_host", None) != host or self.inventory_account.get() not in choices:
            self.inventory_account.set(next(iter(accounts.values())) if len(accounts) == 1 else fallback)
        self._account_host = host
        for button in (self.inventory_login, self.inventory_read, self.inventory_saved):
            button.state(["disabled"] if self.inventory_busy or (only_probe and not login_capable) else ["!disabled"])
        if getattr(self, "inventory_probe", None) is not None:
            self.inventory_probe.state(["disabled"] if not host or probe_denied or self.inventory_busy else ["!disabled"])
        website_button = getattr(self, "inventory_website", None)
        if website_button is not None:
            if host in WEBSITE_LOGIN_SITES:
                website_button.pack(side="left", padx=4, before=self.inventory_saved)
                website_button.state(["disabled"] if catalog_denied or self.inventory_busy else ["!disabled"])
                self.inventory_saved.state(["disabled"] if self.inventory_busy else ["!disabled"])
            else:
                website_button.pack_forget()
        if catalog_denied:
            self.inventory_login.state(["disabled"])
            self.inventory_read.state(["disabled"])
            if history_only:
                self.inventory_saved.state(["disabled"] if self.inventory_busy else ["!disabled"])
                self.inventory_method.set("此站仅保留历史，网页登录和模型检测均已关闭。")
            else:
                self.inventory_method.set("此站禁止联网检测模型，可查看已保存的本地清单。")
            return
        if only_probe and not login_capable:
            self.inventory_method.set("此站使用 API 模型清单。可读取所选密钥的目录。")
            return
        method = self._inventory_login_method(host)
        if ("passkey" in method and "password" in method) or method in ("mixed", "hybrid"):
            label = "按站点配置自动选择通行密钥或保存账号"
        elif "passkey" in method:
            label = "自动选择通行密钥并核验站点账号"
        elif "password" in method:
            label = "自动填充所选保存账号并核验站点身份"
        elif "github" in method:
            label = "通过参考项目自动完成 GitHub 登录"
        elif method == "linuxdo":
            label = "按站点配置自动完成 LinuxDO 登录"
        else:
            label = "按站点页面选择"
        self.inventory_method.set("页面要求登录时：" + label if host else "")

    def _collect_models(self, current_only, login_only=False, website_catalog=False):
        if self.inventory_busy:
            return
        previous = self.inventory_host.get()
        hosts = self._refresh_inventory_hosts()
        host = self.inventory_host.get()
        if not host or (previous and previous != host):
            self.inventory_status.set("请从过滤后的站点清单中确认采集站点。" if hosts else "没有匹配的站点，请核对过滤条件和 browser_sites.json。")
            return
        import site_inventory
        cfg = self.inventory_recipes.get(host, {})
        origin = site_inventory.collection_origin(host, self.inventory_origins, cfg)
        if cfg.get("platform_type") in ("sub2api", "linuxdo") and cfg.get("model_source") == "probe_only":
            self.inventory_status.set(f"{host} 仅检测凭据目录，不登录或采集网页。")
            return
        if (not website_catalog and not login_only
                and site_inventory.probe_only(origin, self.inventory_dir / "browser_sites.json")):
            self.inventory_status.set(f"{host} 使用模型探活，无需读取网页。")
            return
        if not origin:
            self.inventory_status.set("该主机配置了多个协议，请在命令行指定完整网址。")
            return
        if ((getattr(self, "offline_var", None) and self.offline_var.get())
                or (getattr(self, "preview_var", None) and self.preview_var.get())):
            self.inventory_status.set("离线或预演模式下跳过网站采集。")
            return
        path = self.inventory_dir / core.SITES_FILE_NAME
        disk_deny, problem = core.read_probe_deny(str(path)) if path.exists() else (set(), "")
        app_rules = (getattr(self.app, "sites_glob", None) or {}).get("probe-deny")
        try:
            deny = disk_deny | core._probe_deny_hosts(app_rules)
        except core.InjectorError:
            self.inventory_status.set("自定义禁探名单的格式无效。")
            return
        probe_checks = [probe.probe_allowed(host, deny)] if probe is not None else []
        if origin and probe is not None:
            probe_checks.append(probe.probe_allowed(origin, deny))
        probe_denied = bool(probe is None or any(not allowed for allowed, _ in probe_checks))
        permanent_deny_only = bool(probe_checks) and all(
            allowed or reason == probe.PROBE_DENY_REASON for allowed, reason in probe_checks)
        catalog_login_exception = bool(
            login_only and probe_denied and permanent_deny_only
            and self._has_registered_website_login(host, origin))
        if probe is not None and probe.website_history_only(host, origin, cfg.get("login_host"), cfg.get("page"), cfg.get("login_url")):
            self.inventory_status.set(f"{host} 仅保留历史，未发起登录或模型检测。")
            return
        if problem or (probe_denied and not catalog_login_exception):
            self.inventory_status.set("该站未通过禁探名单检查。")
            return
        self.inventory_busy = True
        self.inventory_read.state(["disabled"])
        self.inventory_login.state(["disabled"])
        if getattr(self, "inventory_website", None) is not None:
            self.inventory_website.state(["disabled"])
        self.inventory_status.set(f"正在读取 {host} 已登录窗口的模型清单…" if current_only else
                                   f"正在自动登录并读取 {host} 的模型清单…" if login_only else
                                   f"正在读取 {host} 的公开模型页…")
        result = queue.Queue()
        reference_directory = self.reference_directory.get()
        allow_login = bool(login_only and not current_only)
        login_method = self._inventory_login_method(host)
        reference_recipe = self.reference_recipes.get(host, {})
        binding = next((k for k, label in self.inventory_bindings.get(host, {}).items()
                        if label == self.inventory_account.get()), None)
        profile_root = self.inventory_dir / "browser-profile"
        import browser_inventory
        legacy, _ = getattr(self, "inventory_legacy_bindings", {}).get(binding, (None, None))
        if legacy and not browser_inventory._account_profile(profile_root, origin, binding).is_dir():
            if browser_inventory._account_profile(profile_root, origin, legacy).is_dir():
                binding = legacy
        observed_tables = []
        completed_listings = []
        @site_inventory.detection_scope()
        def worker():
            try:
                import browser_inventory
                if website_catalog:
                    evidence = {}
                    names = browser_inventory.collect_website_catalog(
                        origin, self.inventory_dir / "browser_sites.json", self.inventory_dir / "site_model_inventory.json",
                        reference_directory=reference_directory or None,
                        log=lambda line: self.after(0, self.write_log, line + "\n"), deny_hosts=deny, evidence=evidence)
                    completed_listings.append(evidence.get("complete") is True)
                    if "endpoint_rows" in evidence:
                        observed_tables.append(evidence["endpoint_rows"])
                    result.put((names, None))
                    return
                if (not login_only and site_inventory.probe_only(
                        origin, self.inventory_dir / "browser_sites.json",
                        allow_network=True, deny_hosts=deny)):
                    result.put(([], "probe"))
                    return
                if host not in self.inventory_recipes or (cfg.get("page") and site_inventory.site_origin(cfg["page"]) != origin):
                    result.put(([], "recipe"))
                    return
                options = {"current_only": current_only}
                if reference_directory:
                    options["reference_directory"] = checkin_bridge.root(reference_directory)
                if not current_only:
                    options["allow_login"] = allow_login
                    if allow_login:
                        options["require_authenticated"] = True
                if login_only or current_only:
                    selected = [{}]
                else:
                    selected = core._browser_sessions(cfg, self.inventory_dir / "browser_sites.json",
                        selected_binding=binding, selected_profile=str(profile_root) if binding else None)
                if not current_only:
                    if login_method or reference_recipe:
                        options["login_method"] = login_method
                    if reference_directory and reference_recipe:
                        login_url = reference_recipe["login_url"]
                        if login_method == "saved_password":
                            login_url = reference_recipe.get("password_login_url") or login_url
                        options["login_url"] = login_url
                    options["login_log"] = lambda line: self.after(0, self.write_log, line + "\n")
                names = []
                for session in selected:
                    if not current_only and allow_login and os.name == "nt":
                        options["native_incognito"] = not session.get("account_binding")
                    options.update({k: v for k, v in session.items() if v is not None})
                    evidence = {}
                    found = browser_inventory.collect_logged_in_site(
                        host, self.inventory_dir / "browser_sites.json", self.inventory_dir / "site_model_inventory.json",
                        evidence=evidence, **options)
                    completed_listings.append(evidence.get("complete") is True)
                    if "endpoint_rows" in evidence:
                        observed_tables.append(evidence.get("endpoint_rows"))
                    names.extend(n for n in found if n not in names)
                result.put((names, None))
            except Exception as exc:
                message = str(exc) if isinstance(exc, browser_inventory.InventoryError) or (login_only and isinstance(exc, ValueError)) else type(exc).__name__
                result.put((None, message))

        def finish():
            try:
                names, error = result.get_nowait()
            except queue.Empty:
                self.after(100, finish)
                return
            self.inventory_busy = False
            self._show_login_method()
            if error == "probe":
                self.inventory_status.set(f"{host} 已识别为 Sub2API。普通生成复用已存清单；更新清单请使用独立单站目录检查。")
            elif error == "recipe":
                self.inventory_status.set(f"{host} 尚缺同源模型页配方。")
            elif error:
                self.inventory_status.set(f"{host} 网页读取失败（{error}）。生成时使用其他可用模型来源。")
            elif not names and any(completed_listings):
                self.inventory_status.set(f"{host} 已读取完整模型清单，本次 0 个可选型号。")
                self._show_inventory_models(host, [], observed_tables[0] if len(observed_tables) == 1 else None)
            elif not names:
                self.inventory_status.set(f"{host} 没有返回型号或完整模型清单，原记录保持不变。")
            else:
                self.inventory_status.set(f"{host} 已读取 {len(names)} 个型号。")
                if len(observed_tables) == 1 and observed_tables[0]:
                    self._show_inventory_models(host, names, observed_tables[0])
                else:
                    self._show_inventory_models(host, names)
        threading.Thread(target=worker, daemon=True).start()
        self.after(100, finish)

    def _probe_selected_catalog(self):
        if self.inventory_busy:
            return
        if any(getattr(self, key, None) and getattr(self, key).get() for key in ("offline_var", "preview_var")):
            self.inventory_status.set("离线或预演模式下使用已保存的模型清单。")
            return
        host = self.inventory_host.get()
        if not host:
            self.inventory_status.set("请先选择一个站点。")
            return
        declaration_path = Path(sites_path())
        disk_deny, problem = core.read_probe_deny(str(declaration_path)) if declaration_path.is_file() else (set(), "")
        try:
            deny = disk_deny | core._probe_deny_hosts((getattr(self.app, "sites_glob", None) or {}).get("probe-deny"))
        except core.InjectorError:
            self.inventory_status.set("自定义禁探名单的格式无效。")
            return
        if problem or probe is None or not probe.probe_allowed(host, deny)[0]:
            self.inventory_status.set("该站未通过禁探名单检查。")
            return
        binding = next((key for key, label in self.inventory_bindings.get(host, {}).items()
                        if label == self.inventory_account.get()), None)
        workdir = Path(core.program_dir())
        launcher = ([str(workdir / "cpa-injector.exe")] if getattr(sys, "frozen", False)
                    else [sys.executable, str(Path(__file__).with_name("cpa_account_injector.py"))])
        argv = launcher + ["--probe-catalog-only", "--probe-site", host,
                           "--config", str(config_path()), "--accounts", str(accounts_path()),
                           "--site-inventory", str(self.inventory_dir / "site_model_inventory.json")]
        if declaration_path.is_file():
            argv.extend(["--sites", str(declaration_path)])
        if binding:
            argv.extend(["--probe-binding", binding])
        self.inventory_busy = True
        self._show_login_method()
        self.inventory_status.set(f"正在核对 {host} 的单站目录…")
        result = queue.Queue()

        def worker():
            try:
                completed = subprocess.run(argv, cwd=workdir, capture_output=True, timeout=75,
                                           encoding="utf-8", errors="replace",
                                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
                result.put((completed.returncode, completed.stdout + completed.stderr))
            except (OSError, subprocess.TimeoutExpired):
                result.put((1, "目录读取未完成。\n"))

        def finish():
            try:
                code, output = result.get_nowait()
            except queue.Empty:
                self.after(100, finish)
                return
            self.inventory_busy = False
            self._show_login_method()
            if output:
                self.write_log(output)
            self.inventory_status.set("目录已核验，可查看所选密钥回执。" if code == 0 else "本次未更新目录，请查看运行记录。")

        threading.Thread(target=worker, daemon=True).start()
        self.after(100, finish)

    def _open_saved_inventory(self, api=False):
        host = self.inventory_host.get()
        if not host:
            self.inventory_status.set("请选择要查看的站点。")
            return
        import site_inventory
        try:
            inventory, problems = site_inventory.load(str(self.inventory_dir / "site_model_inventory.json"))
        except site_inventory.InventoryError as error:
            self.inventory_status.set(str(error))
            return
        meta = inventory.get(host, {}).get("site", {})
        account = next((k for k, label in self.inventory_bindings.get(host, {}).items()
                        if label == self.inventory_account.get()), None)
        legacy, section = getattr(self, "inventory_legacy_bindings", {}).get(account, (None, None))
        def account_record(name):
            records = meta.get(name, {})
            older = records.get(legacy)
            if isinstance(older, dict) and older.get("section", section) == section:
                return records.get(account, older)
            return records.get(account)
        failure_note = ""
        if api:
            if not account:
                self.inventory_status.set("请选择要查看 API 回执的账号。")
                return
            scope, listing = "所选密钥 API", account_record("credential_model_lists")
            failure = account_record("credential_failures")
            if isinstance(failure, dict):
                observed = failure.get("last_observed", failure)
                if isinstance(observed, dict) and observed.get("http_status") == 403:
                    reason = {"quota": "配额或余额", "permission": "权限"}.get(observed.get("reason"), "原因未知")
                    review = "已人工确认" if observed.get("operator_confirmed") is True else "自动记录"
                    failure_note = f"最近的目录失败回执：403 · {reason}（{review}）· {observed.get('fetched_at', '')}"
        else:
            scope, listing = site_inventory.saved_website_listing(meta, account)
            if account and legacy and account not in meta.get("browser_model_lists", {}) and account_record("browser_model_lists"):
                scope, listing = site_inventory.saved_website_listing(meta, legacy)
        if listing is None:
            if failure_note:
                self.inventory_status.set(f"{host} · {failure_note}")
                return
            invalid = any(problem.startswith(host + "/site/") for problem in problems)
            self.inventory_status.set(f"{host} 的已存清单格式无效。" if invalid else
                                      f"{host} 暂无已存{'密钥回执' if api else '网页清单'}。")
            return
        status = f"{host} · {scope} · {len(listing['models'])} 个型号 · {listing['fetched_at']}"
        self.inventory_status.set(f"{status}；{failure_note}" if failure_note else status)
        self._show_inventory_models(host, listing["models"], listing.get("endpoint_rows"), scope)

    def _show_inventory_models(self, host, names, endpoint_rows=None, scope="已读取的型号"):
        window = tk.Toplevel(self)
        window.title(f"{host} · {scope} · {len(names)} 个型号")
        window.geometry("540x350")
        body = ttk.Frame(window, padding=8)
        body.pack(expand=True, fill="both")
        if endpoint_rows:
            listing = ttk.Treeview(body, columns=("name", "protocol", "available"), show="headings", selectmode="extended")
            for column, title, width in (("name","模型名称",210), ("protocol","支持的端点",150), ("available","可用性",90)):
                listing.heading(column, text=title)
                listing.column(column, width=width, minwidth=65)
            by_name = {row["name"]: row for row in endpoint_rows}
            for index, name in enumerate(names):
                row = by_name.get(name, {})
                available = {True: "可用", False: "不可用", None: "未标明"}[row.get("available")]
                listing.insert("", "end", iid=str(index), values=(name, "、".join(row.get("endpoint_types", [])), available))
            if names:
                listing.selection_set("0")
            def selected_names():
                return [names[int(index)] for index in listing.selection()]
        else:
            listing = tk.Listbox(body, selectmode=tk.EXTENDED, exportselection=False)
            listing.insert(tk.END, *names)
            if names:
                listing.selection_set(0)
            def selected_names():
                return [listing.get(index) for index in listing.curselection()]
        scroll = ttk.Scrollbar(body, orient="vertical", command=listing.yview)
        scroll.pack(side="right", fill="y")
        listing.configure(yscrollcommand=scroll.set)
        listing.pack(expand=True, fill="both")
        def copy_names():
            selected = selected_names()
            if selected:
                self.clipboard_clear()
                self.clipboard_append("\n".join(selected))
        def site_editor():
            tab = self.app.site_tab
            self.app.nb.select(tab)
            values = list(tab.combo["values"] or ())
            if host not in values:
                tab.combo.configure(values=values + [host])
            if host != tab.host_var.get():
                tab.host_var.set(host)
                tab.refresh_sections()
            return tab
        def edit_site():
            site_editor()
            window.destroy()
        section_labels = {label: section for section, label in SECTION_ORDER}
        chosen = tk.StringVar(window)
        status = tk.StringVar(window)
        def add_selected():
            section = section_labels.get(chosen.get())
            selected = selected_names()
            if not section or not selected:
                status.set("请先选择协议和型号。")
                return
            tab = site_editor()
            box = next((w for w in tab.body.winfo_children()
                        if isinstance(w, SectionBox) and w.section == section), None)
            if box is None or box.mode_var.get() not in ("append", "replace"):
                status.set("该协议尚未声明，请先在站点模型页选定声明模式。")
                return
            existing = {value for m in box.data["models"] for value in (m.get("name"),m.get("alias")) if value}
            added = 0
            refused = 0
            for name in selected:
                if name in existing:
                    continue
                try:
                    core._validate_model_name(name, "")
                except core.InjectorError:
                    refused += 1
                    continue
                box.data["models"].append({"name": name})
                existing.add(name)
                added += 1
            if added:
                box._touch()
                box._refresh_tree()
            status.set(f"已加入 {added} 个型号，已存在 {len(selected)-added-refused} 个，格式无效 {refused} 个。")
        actions = ttk.Frame(window, padding=8)
        actions.pack(fill="x")
        ttk.Button(actions, text="复制所选型号", command=copy_names).pack(side="left")
        ttk.Button(actions, text="打开该站模型编辑页", command=edit_site).pack(side="left", padx=6)
        row = ttk.Frame(window, padding=(8, 0, 8, 4))
        row.pack(fill="x")
        ttk.Combobox(row, textvariable=chosen, values=list(section_labels), state="readonly", width=20).pack(side="left")
        ttk.Button(row, text="加入所选协议", command=add_selected).pack(side="left", padx=4)
        ttk.Label(window, textvariable=status).pack(anchor="w", padx=8)

    def _run_checkin(self):
        site = self.checkin_site_var.get()
        directory = checkin_bridge.root(self.reference_directory.get() or None)
        recipe = checkin_bridge.reference_site_for_id(directory, site)
        if not recipe:
            self.write_log(f"[模型读取] {site} 缺少唯一站点映射，请核对参考目录。\n")
            return
        host = recipe["host"]
        if host not in self._refresh_inventory_hosts():
            self.write_log(f"[模型读取] {host} 不在当前站点范围内。\n")
            return
        self.inventory_host.set(host)
        self._show_login_method()
        if site == "anyrouter" and self.inventory_login_choice.get() == "站点默认":
            self.inventory_login_choice.set("按账号自动")
        if os.name == "nt":
            self.inventory_account.set("公开清单或站点配方")
        if host == "sub.omniai.cc":
            self._collect_models(False, login_only=True, website_catalog=True)
        else:
            self._collect_models(False, login_only=True)

    def _agentrouter_daily(self):
        if self.inventory_busy:
            return
        if self.offline_var.get() or self.preview_var.get():
            self.inventory_status.set("离线或预演模式下跳过签到。")
            return
        import browser_inventory
        import site_inventory
        directory = checkin_bridge.root(self.reference_directory.get() or None)
        recipe = checkin_bridge.reference_site_for_id(directory, "agentrouter")
        if not recipe or checkin_bridge._http_origin(recipe["base_url"]) != ("https", "agentrouter.org", 443):
            self.inventory_status.set("单账号签到需要 AgentRouter 官方站点的配方。")
            return
        host = recipe["host"]
        if host not in self._refresh_inventory_hosts():
            self.inventory_status.set("AgentRouter 不在当前站点范围内。")
            return
        self.inventory_host.set(host)
        self._show_login_method()
        user = os.environ.get("CPA_AGENTROUTER_USERNAME", "")
        password = os.environ.get("CPA_AGENTROUTER_PASSWORD", "")
        if not user or not password:
            confirmed = checkin_bridge.agentrouter_reward_time(directory, self.inventory_dir / "site_model_inventory.json")
            if confirmed:
                self.write_log(f"[AgentRouter] 正式网页清单的代表账号已于 {confirmed} 签到，站方已确认额度到账。\n")
            else:
                self.write_log("[AgentRouter] 未找到该代表账号的当日站方签到回执。本次只读取模型目录。\n")
            self.inventory_account.set("公开清单或站点配方")
            self._collect_models(False)
            return
        cfg = self.inventory_recipes.get(host, {})
        page_url = cfg.get("page", "")
        rules = self.inventory_dir / core.SITES_FILE_NAME
        disk, problem = core.read_probe_deny(str(rules)) if rules.is_file() else (set(), "")
        try:
            deny = disk | core._probe_deny_hosts((self.app.sites_glob or {}).get("probe-deny"))
            if problem or not probe.probe_allowed(page_url, deny)[0]:
                raise ValueError("该站未通过禁探名单检查")
            login = checkin_bridge.agentrouter_http_login(directory, user, password)
        except (ValueError, OSError, KeyError) as exc:
            self.inventory_status.set(f"签到配置无法使用（{type(exc).__name__}）。")
            return
        # A website login does not establish ownership of any of the site's upstream API keys.
        binding = site_inventory.credential_model_binding(recipe["base_url"], "web-account:" + user)
        inventory = self.inventory_dir / "site_model_inventory.json"
        result = queue.Queue()
        self.inventory_busy = True
        self._show_login_method()
        self.inventory_status.set("正在核验 AgentRouter 当日签到与模型页…")

        def work():
            evidence = {}
            try:
                names = browser_inventory.capture_site(host, page_url=page_url, login_url=recipe["login_url"],
                                                       checkin_login=login, evidence=evidence, deny_hosts=deny)
                if (names or evidence.get("endpoint_rows") is not None) and evidence.get("account_verified"):
                    original, data = site_inventory.inventory_view(inventory)
                    browser_inventory.record_browser_listing(data, host, evidence.get("catalog_url") or page_url,
                                                            names, account_binding=binding,
                                                            endpoint_rows=evidence.get("endpoint_rows"),
                                                            complete=evidence.get("complete") is True,
                                                            page_count=evidence.get("page_count"))
                    site_inventory.commit_inventory_view(inventory, original, data)
                result.put((evidence, names, None))
            except Exception as exc:
                result.put((evidence, [], type(exc).__name__))

        def finish():
            try:
                evidence, names, error = result.get_nowait()
            except queue.Empty:
                self.after(100, finish)
                return
            self.inventory_busy = False
            self._show_login_method()
            status = "站点已确认当日签到" if evidence.get("checked_in") else "尚无当日签到回执"
            detail = f"处理失败（{error}）" if error else f"读取 {len(names)} 个型号"
            self.inventory_status.set(f"AgentRouter：{status}，{detail}。")
            self.write_log(self.inventory_status.get() + "\n")
            if names:
                if evidence.get("endpoint_rows"):
                    self._show_inventory_models(host, names, evidence["endpoint_rows"], "所选账号网页")
                else:
                    self._show_inventory_models(host, names)

        threading.Thread(target=work, daemon=True).start()
        self.after(100, finish)

    def _toggle_adv(self):
        if self.adv_open.get():
            self.adv.pack(fill="x", pady=(4, 6))
        else:
            self.adv.pack_forget()

    def write_log(self, text):
        self.log.configure(state="normal")
        self.log.insert("end", text)
        self.log.see("end")
        self.log.configure(state="disabled")

    def open_out_dir(self):
        d = os.path.join(core.program_dir(), "out")
        try:
            os.makedirs(d, exist_ok=True)
            if os.name == "nt":
                os.startfile(d)  # noqa: S606
            else:
                messagebox.showinfo("产出目录", d, parent=self)
        except OSError as exc:
            messagebox.showinfo("产出目录", f"{d}\n\n({exc})", parent=self)

    def health_check(self):
        """配置体检：只看不改。"""
        issues = check_config_health(self.app.account_tab.rows,
                                     self.app.site_tab.sites,
                                     getattr(self.app.site_tab, "config_snapshot", {}))
        win = tk.Toplevel(self)
        win.title("配置体检")
        win.transient(self.app)
        frm = ttk.Frame(win, padding=14)
        frm.pack(fill="both", expand=True)
        ttk.Label(frm, text="配置体检", style="Title.TLabel").pack(anchor="w")
        ttk.Label(frm, text="只读检查，不会修改任何东西。", style="Muted.TLabel").pack(
            anchor="w", pady=(2, 8))
        card = ttk.Frame(frm, style="Card.TFrame", padding=1)
        card.pack(fill="both", expand=True)
        txt = tk.Text(card, wrap="word", font=FONT, background=C_CARD,
                      foreground=C_TEXT, relief="flat", padx=10, pady=8)
        vs = ttk.Scrollbar(card, orient="vertical", command=txt.yview)
        txt.configure(yscrollcommand=vs.set)
        txt.pack(side="left", fill="both", expand=True)
        vs.pack(side="left", fill="y")
        n_err = sum(1 for lv, _ in issues if lv == "err")
        n_warn = sum(1 for lv, _ in issues if lv == "warn")
        for lv, msg in issues:
            mark = {"err": "[X]", "warn": "[!]", "info": "[-]"}[lv]
            txt.insert("end", f"{mark}  {msg}\n\n")
        txt.configure(state="disabled")
        ttk.Label(frm, text=f"共 {len(issues)} 条：错误 {n_err}、注意 {n_warn}",
                  style="Muted.TLabel").pack(anchor="w", pady=(8, 0))
        ttk.Button(frm, text="关闭", command=win.destroy).pack(anchor="e", pady=(8, 0))

        fit_dialog(win, min_w=700, shrink=(txt,))
    def show_diff(self):
        """生成前差异预览：现有配置 vs 将要写出。"""
        snap = getattr(self.app.site_tab, "config_snapshot", {})
        lines = diff_summary(snap, self.app.account_tab.rows,
                             self.app.site_tab.sites, config_path())
        win = tk.Toplevel(self)
        win.title("差异预览")
        win.transient(self.app)
        frm = ttk.Frame(win, padding=14)
        frm.pack(fill="both", expand=True)
        ttk.Label(frm, text="差异预览", style="Title.TLabel").pack(anchor="w")
        ttk.Label(frm, text="站点声明会让你现有配置里的模型发生这些变化（只读）。",
                  style="Muted.TLabel").pack(anchor="w", pady=(2, 8))
        card = ttk.Frame(frm, style="Card.TFrame", padding=1)
        card.pack(fill="both", expand=True)
        txt = tk.Text(card, wrap="word", font=FONT, background=C_CARD,
                      foreground=C_TEXT, relief="flat", padx=10, pady=8)
        vs = ttk.Scrollbar(card, orient="vertical", command=txt.yview)
        txt.configure(yscrollcommand=vs.set)
        txt.pack(side="left", fill="both", expand=True)
        vs.pack(side="left", fill="y")
        for ln in lines:
            txt.insert("end", ln + "\n\n")
        txt.configure(state="disabled")
        ttk.Button(frm, text="关闭", command=win.destroy).pack(anchor="e", pady=(8, 0))

        fit_dialog(win, min_w=640, shrink=(txt,))
    def _build_add_only_argv(self, cfg, acc, st):
        """Only-add mode also omits browser/live-audit/runtime policy flags;
        core itself auto-probes only the newly added upstream types."""
        argv = ["--add-new-upstreams", "--config", cfg, "--accounts", acc,
                "--target", "official"]
        if self.skip_vars["no_sites"].get():
            argv.append("--no-sites")
        else:
            argv += ["--sites", st]
        if self.out_var.get().strip():
            argv += ["--out", self.out_var.get().strip()]
        if self.preview_var.get():
            argv.append("--dry-run")
        if self.offline_var.get():
            argv.append("--offline")
        if self.v8_export_var.get():
            argv += ["--output-format", "v8"]
        if self.skip_vars["no_contracts"].get():
            argv.append("--no-contracts")
        if self.skip_vars["no_vendor_sources"].get():
            argv.append("--no-vendor-sources")
        return argv

    def _build_argv(self, cfg, acc, st, add_only=False):
        if add_only:
            return self._build_add_only_argv(cfg, acc, st)
        argv = ["--config", cfg, "--accounts", acc]
        if self.skip_vars["no_sites"].get():
            argv.append("--no-sites")
            inventory_tab = getattr(getattr(self, "app", None), "site_tab", None)
            deny_policy_needed = (self.refresh_inventory_var.get() or self.browser_inventory_var.get()
                                  or getattr(inventory_tab, "_batch_probe_confirmed", False))
            if deny_policy_needed and not self.offline_var.get():
                # Keep model declarations disabled, while still giving the probe guard the selected
                # file so its global probe-deny policy applies to inventory requests.
                argv += ["--sites", st]
        else:
            argv += ["--sites", st]
        if self.inplace_var.get():
            argv.append("--in-place")
        elif self.out_var.get().strip():
            argv += ["--out", self.out_var.get().strip()]
        if self.preview_var.get():
            argv.append("--dry-run")
        if self.offline_var.get():
            argv.append("--offline")
        if self.official_var.get():
            argv += ["--target", "official"]
            if self.v8_export_var.get():
                argv += ["--output-format", "v8"]
            if self.no_policy_var.get():
                argv.append("--no-runtime-policy")
            else:
                if not self.affinity_var.get():
                    argv.append("--no-session-affinity")
                if self.ttl_var.get().strip():
                    argv += ["--session-affinity-ttl", self.ttl_var.get().strip()]
                cooldown = self.cooldown_var.get().strip()
                if cooldown and cooldown != "300":
                    argv += ["--cooldown-seconds", cooldown]
                if self.keep_debug_var.get():
                    argv.append("--keep-debug")
                if not self.save_cooldown_var.get():
                    argv.append("--no-save-cooldown-status")
        if self.codex_pri_var.get().strip():
            argv += ["--codex-priority", self.codex_pri_var.get().strip()]
        if self.claude_pri_var.get().strip():
            argv += ["--claude-priority", self.claude_pri_var.get().strip()]
        for key, flag in (
            ("no_unsuppress", "--no-unsuppress"),
            ("no_update_existing", "--no-update-existing"),
            ("no_regroup", "--no-regroup"),
            ("no_fix_base_urls", "--no-fix-base-urls"),
            ("no_fix_comments", "--no-fix-comments"),
            ("no_contracts", "--no-contracts"),
        ):
            if self.skip_vars[key].get():
                argv.append(flag)
        if self.preserve_var.get():
            argv.append("--preserve-unselected")
        else:
            argv.append("--update-all")
        if not self.site_inventory_var.get():
            argv.append("--no-site-inventory")
        if self.refresh_inventory_var.get():
            argv.append("--refresh-site-inventory")
        inventory_tab = getattr(getattr(self, "app", None), "site_tab", None)
        if getattr(inventory_tab, "_batch_probe_confirmed", False):
            argv.extend(("--probe-all", "--pre-rules-evidence"))
        if self.browser_inventory_var.get():
            argv.append("--browser-inventory")
            if getattr(self, "reference_directory", None) and self.reference_directory.get():
                argv.extend(["--checkin-directory", self.reference_directory.get()])
            if self.browser_login_var.get():
                argv.append("--browser-login")
            if getattr(self, "browser_headful_var", None) is not None and self.browser_headful_var.get():
                argv.append("--browser-headful")
            if self.browser_current_var.get():
                argv.append("--browser-current")
            browser_hosts_var = getattr(self, "browser_hosts_var", None)
            browser_hosts = browser_hosts_var.get() if browser_hosts_var is not None else ""
            for host in (browser_hosts or "").replace("，", ",").split(","):
                host = host.strip()
                if host:
                    argv.extend(["--browser-site", host])
        if self.multi_host_var.get():
            argv.append("--allow-same-key-multi-host")
        if self.force_var.get():
            argv.append("--force")
        if self.skip_vars.get("no_vendor_sources") is not None and \
                self.skip_vars["no_vendor_sources"].get():
            argv.append("--no-vendor-sources")
        return argv

    def run(self, add_only=False):
        """入口：做完同步的前置校验，然后交给后台线程跑 core.main()。"""
        if add_only and not self.official_var.get():
            messagebox.showerror("不能只新增", "“只新增上游”模式只生成官方服务器配置；"
                                 "请先勾选「生成服务器配置（官方 CLIProxyAPI 镜像）」。", parent=self)
            return
        if add_only and self.offline_var.get():
            messagebox.showerror("不能只新增", "“只新增上游”必须先在线检测新增上游的每种类型，"
                                 "请先取消「不联网（用上次缓存）」。", parent=self)
            return
        if add_only and self.preview_var.get():
            messagebox.showerror("不能只新增", "“只新增上游”必须先在线检测新增上游的每种类型，"
                                 "不能只预览；请取消「只预览，不写文件」。", parent=self)
            return
        self.log.configure(state="normal")
        self.log.delete("1.0", "end")
        self.log.configure(state="disabled")

        # 启动时有输入文件没读出来：界面里是空表，照常生成会把那个文件覆盖成空的。
        # （界面读得出、只是生成器不接受的文件不在这里拦：界面里显示的就是它的内容，
        # 可以在界面里改正；下面写文件之前会把将要写出的内容整体再问生成器一遍。）
        failed = getattr(self.app, "load_errors", None)
        if failed:
            messagebox.showerror("不能生成", load_failure_text(failed), parent=self)
            return

        acc = accounts_path()
        st = sites_path()
        cfg = config_path()
        input_v8 = self._prepare_layout_choice(cfg)
        if self.inplace_var.get() and self.official_var.get() and (self.v8_export_var.get() or input_v8):
            messagebox.showerror(
                "不能直接改写",
                "当前配置按 CLIProxyAPI V8 布局输出；V8 输出必须写到独立文件，"
                "不能就地覆盖 config.yaml。请取消「直接改写 config.yaml」，"
                "使用 out 目录或指定输出路径。",
                parent=self,
            )
            return

        for var, name in ((self.codex_pri_var, "Codex 档位"),
                          (self.claude_pri_var, "Claude 档位")):
            if var.get().strip():
                try:
                    int(var.get().strip())
                except ValueError:
                    messagebox.showwarning("格式不对", f"{name}要填数字。", parent=self)
                    return
        if not self._policy_inputs_valid():
            return

        # 站点声明的 global 段：沿用界面上已有的设置（黑名单、全量检测开关、
        # 别名后缀等），不重新从文件读 —— 否则界面刚改的会被文件里的旧值覆盖。
        glob = dict(getattr(self.app, "sites_glob", {}) or {})
        if self.derive_var.get():
            glob["derive-fields"] = True
        elif glob.get("derive-fields") is not False:
            # 文件里显式写着 derive-fields: false 的不删：那一行连同它上面解释
            # 「为什么关着」的注释是用户写的，没勾选时它本来就是对的。
            glob.pop("derive-fields", None)
        if not glob.get("probe-deny") and glob.get("probe-deny") != []:
            # 显式写着的空名单（probe-deny: []）原样保留：那是用户写的一行，往往带着
            # 「这里填禁探的站」之类的说明；删掉它，文件平白被改写，说明也挪了位置。
            glob.pop("probe-deny", None)
        take_write_notes()       # 上一次留下没取走的说明不算这一次的
        try:
            acc, st, self._preview_inputs = stage_generation_inputs(
                self.app.account_tab.rows, glob, self.app.site_tab.sites,
                acc, st, preview=self.preview_var.get())
        except GeneratorRefusal as exc:
            # 将要写出的内容生成器不接受：真实文件没有动，指出是哪一项，让使用者在界面里改。
            messagebox.showerror("不能生成", str(exc), parent=self)
            return
        except Exception as exc:  # noqa: BLE001
            notes = take_write_notes()
            messagebox.showerror(
                "准备失败",
                f"准备账号及站点声明失败：{exc}" + "".join(chr(10) + chr(10) + note for note in notes),
                parent=self)
            return
        # 改写时发现文件在程序外被改过、已另存一份的，在运行记录里写明另存到了哪里。
        say = getattr(self, "write_log", None)
        for note in take_write_notes():
            if callable(say):
                say("[提示] " + note + "\n")
        if not self.preview_var.get():
            # 启动时生成器不接受的文件，现在已经照通过检查的内容改写过了：那条提示不再成立。
            refusals = getattr(self.app, "load_refusals", None)
            if refusals:
                refusals.clear()
                self.app.refresh_status()

        argv = self._build_argv(cfg, acc, st, add_only=add_only)
        unknown = split_deny_entries(glob.get("probe-deny"))[1]
        if unknown and callable(say) and ("--probe-all" in argv or "--probe-site" in argv):
            # 拒绝检测的是生成器（名单里有认不出的条目就整次不检测），界面不替它做决定；
            # 但它的警告不一定进得了这个窗口的运行记录，所以这里先写明会发生什么。
            say("[警告] 自定义禁探名单里有 %d 行认不出的条目，生成器这次不会发任何检测请求，"
                "模型清单未经检测。请到「站点模型」页点「管理黑名单…」把它们改写成主机名后再检测。\n"
                % len(unknown))
        self._start_job(argv, cfg, add_only=add_only)

    def _start_job(self, argv, cfg, add_only=False):
        """
        起后台线程跑 core.main()。**所有控件操作都在主线程**。

        为什么必须线程化：core.main() 里的探活是网络等待，14 个目标最坏
        8 分钟。同步跑就把 Tk 主线程占死 —— 窗口变「未响应」、日志一个字不出。
        """
        self.write_log("执行参数：" + " ".join(argv) + "\n\n")
        self.btn_run.configure(state="disabled")
        self.btn_add_only.configure(state="disabled")
        self.prog.configure(value=0)
        self.prog_lbl.configure(text="准备中…")
        self._show_prog()

        # cfg 要留给 _finish 用（它原本是 run() 的局部变量，
        # 后半段搬进 _finish 后就成了未定义 —— ast 静态检查确认过）
        self._cur_cfg = cfg
        self._job_started = time.time()
        out_path = self.out_var.get().strip()
        if not out_path:
            if self.inplace_var.get() and not add_only:
                out_path = cfg
            else:
                out_path = os.path.join(core.program_dir(), "out",
                                        output_config_name(
                                            official=self.official_var.get(),
                                            v8_export=self.v8_export_var.get(),
                                            input_v8=config_is_v8(cfg),
                                            add_only=add_only))
        self._job_output = out_path
        self._job_add_only = add_only
        self._q: queue.Queue = queue.Queue()
        self._writer = _QueueLog(self._q)
        self._job_done = False
        preview_inputs = getattr(self, "_preview_inputs", None)

        # 探活进度回调 —— **从工作线程调用**，所以只往队列放消息，不碰控件
        def _on_progress(done, total, host, ok):
            self._q.put(("prog", (done, total, host, ok)))

        try:
            core.set_progress_hook(_on_progress)
        except Exception:  # noqa: BLE001
            pass

        def _worker():
            rc = None
            err = None
            try:
                with contextlib.redirect_stdout(self._writer):
                    rc = core.main(argv)
            except core.InjectorError as exc:
                err = ("注入失败", str(exc))
            except zlib.error as exc:  # noqa: BLE001
                # A damaged/open Word report must not hide a config that was
                # already written before the documentation update.
                traceback_text = traceback.format_exc()
                log_path = os.path.join(core.program_dir(), "out", "gui-worker-error.log")
                try:
                    os.makedirs(os.path.dirname(log_path), exist_ok=True)
                    with open(log_path, "a", encoding="utf-8") as handle:
                        handle.write(traceback_text + "\n")
                except OSError:
                    pass
                output = getattr(self, "_job_output", "")
                if output and os.path.isfile(output) and os.path.getmtime(output) >= getattr(self, "_job_started", 0):
                    self._q.put(("log", "\n[警告] 文档压缩流损坏，已跳过文档更新；配置文件已生成。\n"))
                    rc = 0
                else:
                    err = ("文档压缩错误", f"{exc}\n配置文件未生成；详见 out/gui-worker-error.log")
            except Exception as exc:  # noqa: BLE001
                traceback_text = traceback.format_exc()
                try:
                    log_path = os.path.join(core.program_dir(), "out", "gui-worker-error.log")
                    os.makedirs(os.path.dirname(log_path), exist_ok=True)
                    with open(log_path, "a", encoding="utf-8") as handle:
                        handle.write(traceback_text + "\n")
                except OSError:
                    pass
                err = (f"{type(exc).__name__}", str(exc))
            finally:
                if preview_inputs:
                    preview_inputs.cleanup()
                try:
                    core.set_progress_hook(None)
                except Exception:  # noqa: BLE001
                    pass
                self._q.put(("done", (rc, err, self._writer.getvalue())))

        threading.Thread(target=_worker, daemon=True,
                         name="cpa-generate").start()
        self.after(80, self._pump)

    def _show_prog(self):
        """显示进度区，插回「运行记录」标题之前。

        必须用 before=：pack_forget 之后再 pack() 是**追加到末尾**，
        进度条会跑到日志框下面去。
        """
        try:
            self.prog_frame.pack(fill="x", pady=(0, 4), before=self.log_lbl)
        except tk.TclError:
            self.prog_frame.pack(fill="x", pady=(0, 4))

    def _hide_prog(self):
        try:
            self.prog_frame.pack_forget()
        except tk.TclError:
            pass

    def _pump(self):
        """主线程轮询队列，刷新日志与进度。Tk 只能在主线程被碰。"""
        try:
            while True:
                kind, payload = self._q.get_nowait()
                if kind == "log":
                    self.write_log(payload)
                elif kind == "prog":
                    done, total, host, ok = payload
                    pct = int(done * 100 / max(1, total))
                    self.prog.configure(value=pct)
                    self.prog_lbl.configure(
                        text=f"线上检测 {done}/{total}  {host}"
                             f"{'  取到清单' if ok else '  未取到'}")
                elif kind == "done":
                    self._finish(payload)
                    return
        except queue.Empty:
            pass
        if not self._job_done:
            self.after(80, self._pump)

    def _finish(self, payload):
        """工作线程结束：恢复按钮、收进度条、按结果提示。"""
        rc, err, out_text = payload
        self._job_done = True
        # 生成开始时会清空上一次读进来的网站核对清单；如果这次失败在重新读它之前，预览就不再按
        # 清单算了。不管成败，结束后按勾选项的状态重新读一遍，预览和下一次生成保持一致。
        try:
            if self.site_inventory_var.get():
                core.load_site_inventory_quietly()
            else:
                core.clear_site_inventory()
        except Exception:  # noqa: BLE001 - 预览用的数据读不出来不影响生成结果的提示
            pass
        self.btn_run.configure(state="normal")
        self.btn_add_only.configure(state="normal")
        self.prog.configure(value=100)
        self.prog_lbl.configure(text="完成")
        self.after(1200, self._hide_prog)

        if err is not None:
            self.write_log(f"\n[{err[0]}] {err[1]}\n")
            messagebox.showerror(err[0], err[1], parent=self)
            return

        if rc != 0:
            # 退出码非 0：core 的预期内失败都抛 InjectorError（上面已接），
            # 走到这里是别的原因。把日志末几行带出来，否则用户只看到一个数字。
            tail = [l for l in out_text.strip().splitlines() if l.strip()][-4:]
            messagebox.showwarning(
                "没有完成",
                ("退出码 %d。最后几行记录：" % rc) + "\n\n" + "\n".join(tail)
                + "\n\n退出码含义：2=预期内失败，4=找不到输入文件，"
                  "5=参数不对，130=被中断。",
                parent=self)
            return
        if self.preview_var.get():
            messagebox.showinfo("预览完成",
                                "这是预览，没有写任何文件。\n"
                                "确认没问题后，取消勾选「只预览」再点一次。", parent=self)
            return
        add_only = getattr(self, "_job_add_only", False) is True
        if add_only and "没有发现原配置缺少的上游" in out_text:
            messagebox.showinfo(
                "没有新增上游",
                "原 config.yaml 已包含当前账号表中的全部上游；\n"
                "这次没有写出文件，也没有改动原配置或现有生成文件。",
                parent=self)
            return
        if add_only:
            target = self.out_var.get().strip()
            if not target:
                for line in out_text.splitlines():
                    match = re.match(r"^\[写出\]\s+(.+?)\s{2,}\d+\s+行", line.strip())
                    if match:
                        target = match.group(1).strip()
                        break
            target = target or os.path.join(
                core.program_dir(), "out",
                output_config_name(official=True, v8_export=self.v8_export_var.get(),
                                   input_v8=config_is_v8(), add_only=True))
            messagebox.showinfo(
                "完成",
                "已生成只新增上游的完整配置：\n%s\n\n"
                "原 config.yaml、常规生成文件和已有条目均未改写。" % target,
                parent=self)
            return

        # core 在「本次什么都不用做」时会 log「无需改动，退出。」并**在写文件
        # 之前** return 0。原先这里无条件弹「已生成：<路径>」，于是明明没写
        # 任何文件却报成功，就地模式下更误导（说已生成 config.yaml 但文件未变）。
        if "无需改动" in out_text:
            messagebox.showinfo(
                "无需改动",
                "你现在的配置已经和工具算出的权威值一致，这次没有写任何文件。\n\n"
                "（这是正常结果，不是失败。）", parent=self)
            return

        target = (self._cur_cfg if self.inplace_var.get()
                  else (self.out_var.get().strip()
                        or os.path.join(core.program_dir(), "out",
                                        output_config_name(
                                            official=self.official_var.get(),
                                            v8_export=self.v8_export_var.get(),
                                            input_v8=config_is_v8(self._cur_cfg)))))
        # 把计数带进提示 —— 原先数字只在下方日志里，用户看弹窗不知道改了多少
        stats = []
        for pat, label in (("新增条目 ", "新增"), ("更新既有条目 ", "更新"),
                           ("跳过 ", "跳过"), ("实际重开 ", "实际重开")):
            for line in out_text.splitlines():
                s = line.strip()
                if s.startswith(pat):
                    num = s[len(pat):].split(" ")[0].split("个")[0].strip()
                    if num.isdigit() and num != "0":
                        stats.append(f"{label} {num}")
                    break
        head = "已生成：\n%s" % target
        if stats:
            head += "\n\n这次：" + "、".join(stats)
        messagebox.showinfo(
            "完成",
            head + "\n\n用它替换 CLIProxyAPI 的配置文件即可。\n"
                   "详细改动见下面的「运行记录」。",
            parent=self)


# ---------------------------------------------------------------------------
# 主窗口
# ---------------------------------------------------------------------------

class PriorityTab(ttk.Frame):
    """按类型管理上游档位，写入规范化的 CPA priority。

    Sub2API 数字越小越优先，CPA 数字越大越优先；界面只让用户输入
    Sub2API priority（2/8/14...），内部换算成 CPA 数字并写回 config.yaml。
    """
    TYPES = (
        ("Claude", "claude-api-key"),
        ("Codex", "codex-api-key"),
        ("Gemini", "gemini-api-key"),
        ("OpenAI 兼容", "openai-compatibility"),
    )

    def __init__(self, master, app):
        super().__init__(master, padding=(14, 12, 14, 12))
        self.app = app
        self.orders: dict[str, list[str]] = {}
        self.type_var = tk.StringVar(value="Claude")
        ttk.Label(self, text="上游优先级", style="Title.TLabel").pack(anchor="w")
        ttk.Label(self, text="同类型同上游共用一档；Sub2API 从 2 开始，按 2、8、14… 递增。",
                  style="Muted.TLabel").pack(anchor="w", pady=(2, 8))
        top = ttk.Frame(self); top.pack(fill="x", pady=(0, 8))
        ttk.Label(top, text="类型：").pack(side="left")
        combo = ttk.Combobox(top, textvariable=self.type_var, state="readonly", width=16,
                             values=[label for label, _ in self.TYPES])
        combo.pack(side="left")
        combo.bind("<<ComboboxSelected>>", lambda _e: self._render())
        ttk.Button(top, text="刷新", command=self._load).pack(side="right")
        ttk.Button(top, text="应用到 config.yaml", command=self._apply,
                   style="Accent.TButton").pack(side="right", padx=(0, 6))
        card = ttk.Frame(self, style="Card.TFrame", padding=1)
        card.pack(fill="both", expand=True)
        self.tree = ttk.Treeview(card, columns=("host", "keys", "rank", "sub", "cpa"),
                                 show="headings", selectmode="extended", height=14)
        for key, label, width in (("host", "上游", 280), ("keys", "Key 数", 70),
                                  ("rank", "档位", 60), ("sub", "Sub2API priority", 130),
                                  ("cpa", "CPA priority", 110)):
            self.tree.heading(key, text=label)
            self.tree.column(key, width=width, minwidth=50, anchor="center" if key != "host" else "w")
        scroll = ttk.Scrollbar(card, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=scroll.set)
        self.tree.pack(side="left", fill="both", expand=True); scroll.pack(side="left", fill="y")
        # Drag a row to reorder; the rank/Sub2API/CPA numbers are derived from
        # the resulting order and refresh immediately.  Apply still remains an
        # explicit write to config.yaml.
        self._drag_iid = None
        self._drag_origin = None
        self.tree.bind("<ButtonPress-1>", self._drag_start, add="+")
        self.tree.bind("<B1-Motion>", self._drag_motion, add="+")
        self.tree.bind("<ButtonRelease-1>", self._drag_drop, add="+")
        self.tree.configure(cursor="hand2")
        side = ttk.Frame(self); side.pack(fill="x", pady=(8, 0))
        ttk.Button(side, text="编辑所选档位…", command=self._edit).pack(side="left")
        ttk.Button(side, text="批量设置选中档位…", command=self._batch).pack(side="left", padx=6)
        ttk.Button(side, text="预览变更", command=self._preview).pack(side="left", padx=6)
        self.note = ttk.Label(self, text="", style="Muted.TLabel")
        self.note.pack(anchor="w", pady=(6, 0))
        ttk.Label(self, text="可直接拖拽行排序；松开后档位和 priority 数字立即重算，点“应用到 config.yaml”才写盘。",
                  style="Muted.TLabel").pack(anchor="w", pady=(2, 0))
        self._load()

    def _section(self):
        return dict(self.TYPES)[self.type_var.get()]

    def _read(self):
        return yaml.safe_load(Path(config_path()).read_text(encoding="utf-8")) or {}

    def _load(self):
        try:
            doc = self._read()
        except Exception as exc:
            self.note.configure(text="读取 config.yaml 失败：%s" % exc)
            return
        self.orders.clear()
        for _label, section in self.TYPES:
            groups = {}
            for entry in doc.get(section) or []:
                if not isinstance(entry, dict):
                    continue
                base = entry.get("base-url") or ""
                try:
                    host = core.host_of(core.normalize_base_url(base, section))
                except Exception:
                    host = ""
                if not host:
                    continue
                keys = entry.get("api-key-entries") or []
                count = len(keys) if isinstance(keys, list) else (1 if entry.get("api-key") else 0)
                rec = groups.setdefault(host, {"priority": entry.get("priority"), "keys": 0})
                rec["keys"] += count
                if rec["priority"] is None:
                    rec["priority"] = entry.get("priority")
            ordered = sorted(groups.items(), key=lambda item: (
                -(item[1]["priority"] if isinstance(item[1]["priority"], int) else -10**9),
                item[0]))
            self.orders[section] = [host for host, _ in ordered]
        self._render()

    def _render(self):
        section = self._section()
        self.tree.delete(*self.tree.get_children())
        order = self.orders.get(section) or []
        doc = self._read()
        groups = {}
        for entry in doc.get(section) or []:
            if not isinstance(entry, dict):
                continue
            try:
                host = core.host_of(core.normalize_base_url(entry.get("base-url") or "", section))
            except Exception:
                host = ""
            if host:
                groups.setdefault(host, []).append(entry)
        total = len(order)
        for rank, host in enumerate(order, 1):
            entries = groups.get(host, [])
            keys = sum(len(e.get("api-key-entries") or []) if isinstance(e.get("api-key-entries"), list)
                       else (1 if e.get("api-key") else 0) for e in entries)
            sub = 2 + (rank - 1) * 6
            cpa = 2 + (total - rank) * 6
            self.tree.insert("", "end", iid=host, values=(host, keys, rank, sub, cpa))
        self.note.configure(text="%s：%d 个上游；顺序从上到下为高到低。" % (self.type_var.get(), total))

    def _drag_start(self, event):
        iid = self.tree.identify_row(event.y)
        if not iid:
            self._drag_iid = None
            return
        self._drag_iid = iid
        self._drag_origin = self.tree.index(iid)
        self.tree.selection_set(iid)
        self.tree.focus(iid)

    def _drag_motion(self, event):
        if not self._drag_iid:
            return
        target = self.tree.identify_row(event.y)
        if target and target != self._drag_iid:
            self.tree.selection_set(self._drag_iid)
            self.tree.see(target)

    def _drag_drop(self, event):
        iid = self._drag_iid
        self._drag_iid = None
        if not iid:
            return
        target = self.tree.identify_row(event.y)
        order = list(self.orders.get(self._section()) or [])
        if iid not in order:
            return
        if target and target in order:
            target_index = order.index(target)
        else:
            target_index = len(order) - 1
        if target_index == order.index(iid):
            return
        # _move takes a 1-based destination rank.  Dropping on a row inserts
        # the dragged host at that row's position and recomputes all numbers.
        self._move([iid], target_index + 1)
        if iid in self.tree.get_children():
            self.tree.selection_set(iid)
            self.tree.focus(iid)

    def _selected(self):
        return [self.tree.item(iid, "values")[0] for iid in self.tree.selection()]

    def _move(self, hosts, start_rank):
        section = self._section()
        current = list(self.orders.get(section) or [])
        hosts = [h for h in hosts if h in current]
        if not hosts:
            return
        start = max(0, min(start_rank - 1, len(current) - len(hosts)))
        rest = [h for h in current if h not in hosts]
        current = rest[:start] + hosts + rest[start:]
        self.orders[section] = current
        self._render()

    def _edit(self):
        selected = self._selected()
        if len(selected) != 1:
            messagebox.showinfo("优先级", "请选择恰好一个上游。", parent=self)
            return
        current = (self.orders.get(self._section()) or []).index(selected[0]) + 1
        value = simpledialog.askinteger(
            "编辑档位", "当前档位 %d。输入新的 Sub2API priority（2、8、14…）：" % current,
            parent=self, minvalue=2)
        if value is None:
            return
        if value < 2 or value % 2 or (value - 2) % 6:
            messagebox.showerror("优先级", "必须是 2 开始的偶数，并按 6 递增：2、8、14、20…", parent=self)
            return
        self._move(selected, (value - 2) // 6 + 1)

    def _batch(self):
        selected = self._selected()
        if not selected:
            messagebox.showinfo("优先级", "请先选择要批量调整的上游。", parent=self)
            return
        value = simpledialog.askinteger(
            "批量档位", "从哪个 Sub2API priority 开始（2、8、14…）？\n选中的上游按表格顺序占用后续档位。",
            parent=self, minvalue=2)
        if value is None:
            return
        if value < 2 or value % 2 or (value - 2) % 6:
            messagebox.showerror("优先级", "必须是 2 开始的偶数，并按 6 递增。", parent=self)
            return
        self._move(selected, (value - 2) // 6 + 1)

    def _preview(self):
        try:
            lines = Path(config_path()).read_text(encoding="utf-8").splitlines()
            _new, report = core.normalize_priorities_in_lines(lines, self.orders)
        except Exception as exc:
            messagebox.showerror("预览失败", str(exc), parent=self)
            return
        rows = [r for r in report if r["section"] == self._section()]
        text = "\n".join("%s：%s → %s（%d 个 Key）" % (r["host"], r["old"], r["new"], r["keys"])
                         for r in rows)
        messagebox.showinfo("优先级预览", text or "没有可调整的上游。", parent=self)

    def _apply(self):
        if not messagebox.askyesno("应用优先级", "把当前顺序写入 config.yaml？会先备份原文件。", parent=self):
            return
        path = Path(config_path())
        try:
            original = path.read_text(encoding="utf-8")
            lines = original.splitlines()
            new_lines, _report = core.normalize_priorities_in_lines(lines, self.orders)
            backup = path.with_name(path.name + ".bak-priority")
            shutil.copy2(path, backup)
            tmp = path.with_name(path.name + ".priority.tmp")
            tmp.write_text("\n".join(new_lines) + "\n", encoding="utf-8", newline="\n")
            os.replace(tmp, path)
        except Exception as exc:
            messagebox.showerror("应用失败", str(exc), parent=self)
            return
        self._load()
        messagebox.showinfo("优先级", "已写入 config.yaml；备份：%s" % backup.name, parent=self)


class App(tk.Tk):
    def __init__(self, *, embedded=False):
        super().__init__()
        self.title(APP_TITLE)
        self.geometry("1080x740")
        self.minsize(940, 620)
        try:
            self.option_add("*Font", FONT)
        except Exception:  # noqa: BLE001
            pass
        init_style(self)          # 必须在建控件之前

        # ---- 顶栏：标题 + 一句话说明当前在哪一步 ----
        head = ttk.Frame(self, style="TFrame", padding=(16, 12, 16, 6))
        head.pack(fill="x")
        ttk.Label(head, text=APP_TITLE, style="Title.TLabel").pack(side="left")
        self.head_hint = ttk.Label(head, text="", style="Muted.TLabel")
        self.head_hint.pack(side="left", padx=(14, 0))
        if not embedded:
            ttk.Button(head, text="统一管理", command=self._open_unified_panel).pack(side="right")

        nb = ttk.Notebook(self)
        nb.pack(fill="both", expand=True, padx=12, pady=(0, 8))

        self.account_tab = AccountTab(nb, self)
        self.site_tab = SiteTab(nb, self)
        self.gen_host = ScrollHost(nb)
        self.gen_tab = GenerateTab(self.gen_host.inner, self)
        self.gen_tab.pack(fill="both", expand=True)
        self.priority_tab = PriorityTab(nb, self)
        nb.add(self.account_tab, text="① 账号")
        nb.add(self.site_tab, text="② 站点模型")
        nb.add(self.gen_host, text="③ 生成")
        nb.add(self.priority_tab, text="④ 优先级")
        self.nb = nb
        nb.bind("<<NotebookTabChanged>>", lambda e: self._on_tab())

        # ---- 状态栏：常驻显示关键计数与文件位置 ----
        self.status = ttk.Label(self, text="", style="Status.TLabel", anchor="w")
        self.status.pack(fill="x", side="bottom")

        # 站点声明文件的 global 段。由 _load 填入，GenerateTab 保存时回写。
        self.sites_glob = {}
        self._load()
        self._on_tab()

    def _open_operator_listing_help(self):
        """LinuxDo 人工辅助截图的图形化入口与运行前提示。"""
        import operator_listing
        directory = operator_listing._base_dir()
        text = (
            "LinuxDo 专用截图\n\n"
            "仅用于已声明为 LinuxDo 且本批不能网页登录的站点：\n"
            "  runanytime.hxi.me\n"
            "  Venlacy、Windhub 仅检测接口。Facai 仅保留历史，网页登录和模型检测均关闭。\n\n"
            "目录：\n"
            "  <OPERATOR_LISTING_DIR>/<host>/<section>/\n\n"
            "示例：\n"
            "  operator-listings/runanytime.hxi.me/codex-api-key/screenshot.png\n"
            "  operator-listings/runanytime.hxi.me/codex-api-key/screenshot.txt\n\n"
            "图片要求：\n"
            "  PNG / JPG / JPEG / WebP\n"
            "  ≤ 12 MiB，像素 ≤ 2400 万\n"
            "  最短边 ≥ 600 px，最长边 ≤ 12000 px\n"
            "  完整显示模型名；不得包含 Key、Cookie、邮箱\n\n"
            "清单要求：\n"
            "  同目录必须有同名 .txt 或 .json\n"
            "  .txt 每行一个模型名\n"
            "  .json 格式 {\"models\":[\"...\"]}\n\n"
            "Tesseract OCR 已随项目放在 tools/tesseract；\n"
            "程序优先使用该内置版本，无需另装。\n"
            "没有 sidecar 时会自动 OCR。\n\n"
            "当前目录：\n" + str(directory)
        )
        if messagebox.askyesno("人工截图清单", text + "\n\n现在打开该目录吗？", parent=self):
            try:
                directory.mkdir(parents=True, exist_ok=True)
                if os.name == "nt":
                    os.startfile(str(directory))  # type: ignore[attr-defined]
            except OSError as exc:
                messagebox.showerror("人工截图清单", f"无法打开目录：{exc}", parent=self)

    def _open_unified_panel(self):
        directory = checkin_bridge.converter_directory()
        if directory is None:
            chosen = filedialog.askdirectory(parent=self, title="选择包含 control_panel.pyw 的转换项目")
            if not chosen:
                return
            directory = Path(chosen)
            if not (directory / "control_panel.pyw").is_file():
                messagebox.showerror("统一管理", "所选目录没有 control_panel.pyw。", parent=self)
                return
            try:
                checkin_bridge.remember_directory("converter", directory)
            except OSError:
                pass
        if getattr(sys, "frozen", False):
            python = shutil.which("pythonw") or shutil.which("pyw") or shutil.which("python3") or shutil.which("python")
        else:
            pythonw = Path(sys.executable).with_name("pythonw.exe")
            python = str(pythonw) if os.name == "nt" and pythonw.is_file() else sys.executable
        if not python:
            messagebox.showerror("统一管理", "请安装项目所需的 Python 并将它加入 PATH。", parent=self)
            return
        try:
            subprocess.Popen([python, str(directory / "control_panel.pyw"), "--injector-dir", core.program_dir()],
                             cwd=directory)
        except OSError as exc:
            messagebox.showerror("统一管理", f"无法启动统一面板（{type(exc).__name__}）。", parent=self)

    def _on_tab(self):
        try:
            i = self.nb.index(self.nb.select())
        except tk.TclError:
            return
        hints = [
            "把中转站账号填进来",
            "登记各站的自定义模型（不懂可跳过）",
            "生成配置文件",
        ]
        if 0 <= i < len(hints):
            self.head_hint.configure(text=hints[i])

    def _load(self):
        acc = accounts_path()
        st = sites_path()
        # 先加载官方厂商源（用缓存，不联网），模型库才能标注「官方源新增」
        # 与「三段入选」。拿不到就静默跳过 —— 界面要照常可用。
        #
        # 顺序要紧：厂商源决定 select_models 的判据（gemini 的 group、
        # codex 的 visibility=hide），必须在任何分档计算之前到位。
        _load_vendor_facts()
        # 声明文件也要灌进 core —— 界面原先从不调 core.load_sites()，于是
        # core.ACTIVE_ALIAS_SUFFIXES 用的是硬编码默认值、core.SITE_SECTIONS
        # 只有内置那几条。用户在 custom_models.yaml 里改了 global.alias-suffixes
        # 或声明了别的站，界面全算不到，而注入器是读文件的 —— 两边口径不同，
        # 界面预览与实际产出必然对不上。
        #
        # 生成器拒绝这份文件时把原因留着：界面自己的读法比生成器宽（不认识的段名、
        # 写错的 mode、不合规的模型名它都照单全收），只看界面读不读得出来的话，
        # 一份生成器根本不接受的文件会被当成正常文件。
        sites_refused = None
        try:
            core.load_sites(st, _catalog())
        except Exception as exc:  # noqa: BLE001
            sites_refused = exc
        # 网站核对清单也读进来：生成时按它定模型的站，界面里的预览要算出同样的结果。
        # 读不了时预览按没有清单算；生成时生成器会停止并说明原因，这里只记下来备查。
        self.inventory_problem = core.load_site_inventory_quietly()
        _PLAN_MODELS_CACHE["key"] = None   # 上面两步改了判据，缓存作废
        # 读不出来的输入文件记在 load_errors。只要有一个读取失败，界面里显示的就不是文件的
        # 真实内容；这时点生成会把那个文件覆盖成空的（独立审查复现：custom_models.yaml 里
        # 一处 update: "true" 的笔误，点一次生成，全部站点声明和注释都没了）。
        # 所以读取失败时弹窗说明，并且在修好之前拒绝生成（见 GenerateTab.run）。
        #
        # 界面读得出、只是生成器不接受的文件另记在 load_refusals，不算读取失败：界面里
        # 显示的就是它的内容。这种文件界面自己就写得出来（早先版本写出的重复站点记录、
        # 手动填的不合规模型名），算成读取失败的话使用者在界面里怎么改都保存不了，只能
        # 去手改一份写着「不用手改」的文件。它们不会因此被随手改写：点生成时将要写出的
        # 内容先整体问一遍生成器（stage_generation_inputs），通过了才动文件。
        self.load_errors = {}
        self.load_refusals = {}
        self.merged_hosts = []
        try:
            rows = load_accounts_file(acc)
        except Exception as exc:  # noqa: BLE001
            rows = []
            self.load_errors["账号表 accounts.txt"] = str(exc)
        self.account_tab.load(rows)
        try:
            self.sites_glob, sites = load_sites_file(st)
        except Exception as exc:  # noqa: BLE001
            self.sites_glob = {}
            sites = []
            # 两边都读不出来时用生成器的说法：它带着文件位置和改法，比解析库的原话好懂。
            self.load_errors["站点声明 custom_models.yaml"] = (
                core.redact_sensitive(str(sites_refused)) if sites_refused is not None else str(exc))
        else:
            if sites_refused is not None:
                reason = core.redact_sensitive(str(sites_refused))
                for site in sites:
                    for body in site["sections"].values():
                        for secret in body.get("key_props") or {}:
                            reason = reason.replace(secret, "[已隐去]")
                self.load_refusals["站点声明 custom_models.yaml"] = reason
                self.merged_hosts = _repeated_site_hosts(st)
        # 把文件里的自定义禁探名单灌进 probe 模块。
        # **必须在这里做**：原先只有「管理黑名单」对话框会调 set_deny_hosts，
        # 于是重启后内存里名单为空，界面摘要显示「（无）」，对话框预填空白，
        # 用户什么都不改点一下「保存黑名单」就把已存名单整个抹掉（实测确认）。
        if probe is not None:
            try:
                probe.set_deny_hosts(self.sites_glob.get("probe-deny") or [])
            except Exception:  # noqa: BLE001
                pass
        self.site_tab.load(sites)
        # 「自动推算模型参数」跟着文件里的 global.derive-fields 走。不这样做的话复选框
        # 每次启动都是未勾选，一点生成就把文件里已经开启的设置静默关掉。
        try:
            self.gen_tab.derive_var.set(bool(self.sites_glob.get("derive-fields")))
        except (AttributeError, tk.TclError):
            pass
        self.refresh_status()
        if self.load_errors or self.load_refusals:
            self.after_idle(self._report_load_errors)

    def _report_load_errors(self):
        if self.load_errors:
            messagebox.showerror("有文件读取失败", load_failure_text(self.load_errors), parent=self)
        if getattr(self, "load_refusals", None):
            messagebox.showwarning("文件里有生成器不接受的写法",
                                   load_refusal_text(self.load_refusals, getattr(self, "merged_hosts", ())),
                                   parent=self)

    def refresh_status(self):
        """状态栏汇总。任何改动后都可调一次。"""
        n_acc = len(self.account_tab.rows)
        hosts = sorted({r["url"].strip().split("://")[-1].split("/")[0].lower()
                        for r in self.account_tab.rows if r.get("url")})
        n_decl = len(self.site_tab.sites)
        cfg_ok = os.path.isfile(config_path())
        failed = getattr(self, "load_errors", None)
        refused = getattr(self, "load_refusals", None)
        self.status.configure(
            text=((f"⚠ 读取失败：{'、'.join(failed)}（修好之前不能生成）    ·    " if failed else "")
                  + (f"⚠ 生成器不接受现在的写法：{'、'.join(refused)}（在界面里改正后再生成）    ·    "
                     if refused else "")
                  + f"账号 {n_acc} 个 / 上游 {len(hosts)} 个站"
                  f"    ·    站点声明 {n_decl} 个"
                  f"    ·    源配置 {'已找到' if cfg_ok else '缺失（将自动生成）'}"
                  f"    ·    {core.program_dir()}")
        )


def main():
    app = App()
    app.mainloop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
