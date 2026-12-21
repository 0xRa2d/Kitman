#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Kitman clipboard button (Windows).

Copy some text (Ctrl+C) and a small button pops up next to the cursor.
Click it and a floating window shows the masked (or restored) text, ready
to review, edit and copy. It never steals focus from the app you're in.

This runs inside the main Kitman window (Kitman.py starts it), with a tray
icon next to the clock. Running this file on its own starts Kitman hidden.

No global hotkeys, no injected keystrokes, no keyboard hook.

    test:  python kitman_shortcut.py --test
"""
import json
import os
import sys
import time
import threading
import ctypes
import traceback
from ctypes import wintypes
from pathlib import Path

user32 = ctypes.windll.user32
kernel32 = ctypes.windll.kernel32


def _fatal(msg):
    user32.MessageBoxW(0, msg, "Kitman", 0x10)
    sys.exit(1)


try:
    import tkinter as tk
except ImportError:
    _fatal("This Python install has no Tkinter.\n"
           "Reinstall Python from python.org and keep \"tcl/tk and IDLE\" ticked.")

HERE = Path(sys.executable).resolve().parent if getattr(sys, "frozen", False) else Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
try:
    from Kitman import (Masker, load_config, app_dir, config_stamp, SharedMapping,   # noqa: E402
                        WORD_TOKEN_RE, PLACE_V4_RE, _FAKE_MAC_RE, _FAKE_V6_RE, REDACTED, LocalNER,
                        highlight_spans, HL, _VK_ZOOM, TEXT_SIZE, TEXT_SIZE_RANGE,
                        bidi, asset)
except ImportError as e:
    _fatal("Kitman.py must sit in the same folder as kitman_shortcut.py.\n\n" + str(e))

LOG_PATH = app_dir() / "kitman_shortcut.log"
DEBUG_PATH = app_dir() / "kitman_debug.log"
DEBUG = "--debug" in sys.argv or (app_dir() / "debug.flag").exists()   # drop an empty debug.flag to trace


def dbg(msg):
    """--debug only. Never writes clipboard content, just what happened to it."""
    if not DEBUG:
        return
    try:
        with open(DEBUG_PATH, "a", encoding="utf-8") as f:
            f.write(f"{time.strftime('%H:%M:%S')}  {msg}\n")
    except Exception:
        pass


def log_error(where):
    """pythonw has no console, so problems go to a small log file next to the app."""
    try:
        with open(LOG_PATH, "a", encoding="utf-8") as f:
            f.write(f"--- {time.strftime('%Y-%m-%d %H:%M:%S')}  {where}\n{traceback.format_exc()}\n")
    except Exception:
        pass


CF_UNICODETEXT = 13
ERROR_ALREADY_EXISTS = 183
GWL_EXSTYLE = -20
WS_EX_NOACTIVATE = 0x08000000
WS_EX_TOPMOST = 0x00000008
HWND_TOPMOST = ctypes.c_void_p(-1)
SWP_NOSIZE = 0x0001
SWP_NOMOVE = 0x0002
SWP_NOACTIVATE = 0x0010
SWP_SHOWWINDOW = 0x0040
GA_ROOT = 2
SW_SHOWNOACTIVATE = 4


class _POINT(ctypes.Structure):
    _fields_ = [("x", ctypes.c_long), ("y", ctypes.c_long)]


# explicit signatures, otherwise ctypes truncates 64-bit HWNDs
user32.GetCursorPos.argtypes = [ctypes.POINTER(_POINT)]
user32.LoadImageW.restype = wintypes.HANDLE
user32.LoadImageW.argtypes = [wintypes.HINSTANCE, wintypes.LPCWSTR, wintypes.UINT,
                              ctypes.c_int, ctypes.c_int, wintypes.UINT]
user32.GetAncestor.restype = wintypes.HWND
user32.GetAncestor.argtypes = [wintypes.HWND, wintypes.UINT]
user32.GetWindowLongW.restype = ctypes.c_long
user32.GetWindowLongW.argtypes = [wintypes.HWND, ctypes.c_int]
user32.SetWindowLongW.restype = ctypes.c_long
user32.SetWindowLongW.argtypes = [wintypes.HWND, ctypes.c_int, ctypes.c_long]
user32.SetWindowPos.restype = wintypes.BOOL
user32.SetWindowPos.argtypes = [wintypes.HWND, wintypes.HWND, ctypes.c_int, ctypes.c_int,
                                ctypes.c_int, ctypes.c_int, wintypes.UINT]
user32.ShowWindow.argtypes = [wintypes.HWND, ctypes.c_int]
user32.SetForegroundWindow.argtypes = [wintypes.HWND]


def _cursor_pos():
    pt = _POINT()
    user32.GetCursorPos(ctypes.byref(pt))
    return pt.x, pt.y


def _overlay(win):
    """Show the window floating on top WITHOUT stealing focus from the active window."""
    try:
        win.update_idletasks()
        hwnd = user32.GetAncestor(win.winfo_id(), GA_ROOT)
        ex = user32.GetWindowLongW(hwnd, GWL_EXSTYLE)
        user32.SetWindowLongW(hwnd, GWL_EXSTYLE, ex | WS_EX_NOACTIVATE | WS_EX_TOPMOST)
        user32.ShowWindow(hwnd, SW_SHOWNOACTIVATE)
        user32.SetWindowPos(hwnd, HWND_TOPMOST, 0, 0, 0, 0,
                            SWP_NOSIZE | SWP_NOMOVE | SWP_NOACTIVATE | SWP_SHOWWINDOW)
        return hwnd
    except Exception as e:
        print("overlay:", e)
        return None


# ---- custom thin scrollbar (dark trough, orange thumb, grows on hover) -----
class _Scroller(tk.Canvas):
    def __init__(self, parent, dark="#1e1e1e", thumb="#ffb04d", thumb_hi="#ffc878"):
        tk.Canvas.__init__(self, parent, width=14, bg=dark, highlightthickness=0, bd=0, takefocus=0)
        self.command = None                 # set to the Text widget's yview
        self.thumb, self.thumb_hi = thumb, thumb_hi
        self._lo, self._hi = 0.0, 1.0
        self._thick = 4                      # thumb thickness. Not self._w: tkinter uses that name itself
        self._hot = False
        self._grab = None
        self.bind("<Configure>", lambda e: self._draw())
        self.bind("<Enter>", lambda e: self._hot_set(True))      # mouse NEAR it (14px zone) -> grow
        self.bind("<Leave>", lambda e: self._hot_set(False))
        self.bind("<Button-1>", self._press)
        self.bind("<B1-Motion>", self._drag)
        self.bind("<ButtonRelease-1>", lambda e: setattr(self, "_grab", None))
        self.bind("<MouseWheel>", self._wheel)

    def set(self, lo, hi):                   # called by Text yscrollcommand
        self._lo, self._hi = float(lo), float(hi)
        self._draw()

    def _hot_set(self, hot):
        self._hot = hot
        self._thick = 11 if hot else 4
        self._draw()

    def _span(self):
        h = max(self.winfo_height(), 1)
        y0, y1 = self._lo * h, self._hi * h
        if y1 - y0 < 24:
            m = (y0 + y1) / 2
            y0, y1 = m - 12, m + 12
        return y0, y1

    def _draw(self):
        self.delete("all")
        if self._hi - self._lo >= 0.999:
            return                           # everything visible -> no bar
        w_box = self.winfo_width()
        y0, y1 = self._span()
        w = self._thick
        x1 = w_box - 2
        x0 = x1 - w
        col = self.thumb_hi if self._hot else self.thumb
        self.create_oval(x0, y0, x1, y0 + w, fill=col, outline="")
        self.create_oval(x0, y1 - w, x1, y1, fill=col, outline="")
        self.create_rectangle(x0, y0 + w / 2, x1, y1 - w / 2, fill=col, outline="")

    def _press(self, e):
        y0, y1 = self._span()
        self._grab = (e.y - y0) if (y0 <= e.y <= y1) else (y1 - y0) / 2
        self._drag(e)

    def _drag(self, e):
        if self._grab is None or not self.command:
            return
        h = max(self.winfo_height(), 1)
        frac = (e.y - self._grab) / h
        frac = max(0.0, min(max(0.0, 1.0 - (self._hi - self._lo)), frac))
        self.command("moveto", frac)

    def _wheel(self, e):
        if self.command:
            self.command("scroll", int(-e.delta / 120), "units")


# ---- clipboard (plain Win32 via ctypes, writes kept out of Win+V history / cloud) ----
GMEM_MOVEABLE = 0x0002

user32.OpenClipboard.argtypes = [wintypes.HWND]
user32.OpenClipboard.restype = wintypes.BOOL
user32.CloseClipboard.restype = wintypes.BOOL
user32.EmptyClipboard.restype = wintypes.BOOL
user32.IsClipboardFormatAvailable.argtypes = [wintypes.UINT]
user32.IsClipboardFormatAvailable.restype = wintypes.BOOL
user32.GetClipboardData.argtypes = [wintypes.UINT]
user32.GetClipboardData.restype = wintypes.HANDLE
user32.SetClipboardData.argtypes = [wintypes.UINT, wintypes.HANDLE]
user32.SetClipboardData.restype = wintypes.HANDLE
user32.RegisterClipboardFormatW.argtypes = [wintypes.LPCWSTR]
user32.RegisterClipboardFormatW.restype = wintypes.UINT
user32.GetClipboardSequenceNumber.restype = wintypes.DWORD
kernel32.GlobalAlloc.argtypes = [wintypes.UINT, ctypes.c_size_t]
kernel32.GlobalAlloc.restype = wintypes.HGLOBAL
kernel32.GlobalLock.argtypes = [wintypes.HGLOBAL]
kernel32.GlobalLock.restype = ctypes.c_void_p
kernel32.GlobalUnlock.argtypes = [wintypes.HGLOBAL]
kernel32.GlobalFree.argtypes = [wintypes.HGLOBAL]

_CF_EXCLUDE = user32.RegisterClipboardFormatW("ExcludeClipboardContentFromMonitorProcessing")
_CF_NOHIST = user32.RegisterClipboardFormatW("CanIncludeInClipboardHistory")
_CF_NOCLOUD = user32.RegisterClipboardFormatW("CanUploadToCloudClipboard")


def _put(fmt, data):
    """Copy raw bytes into a global block and hand it to the clipboard."""
    h = kernel32.GlobalAlloc(GMEM_MOVEABLE, len(data))
    if not h:
        return False
    ptr = kernel32.GlobalLock(h)
    if not ptr:
        kernel32.GlobalFree(h)
        return False
    ctypes.memmove(ptr, data, len(data))
    kernel32.GlobalUnlock(h)
    if not user32.SetClipboardData(fmt, h):
        kernel32.GlobalFree(h)              # still ours if the clipboard refused it
        return False
    return True


BUSY_MIN_CHARS = 20_000    # shorter text is checked in a blink, no need for the "working" pill


def _clip_get():
    # the app that just copied often still holds the clipboard open, so try a few times
    for _ in range(12):
        if user32.OpenClipboard(None):
            try:
                if not user32.IsClipboardFormatAvailable(CF_UNICODETEXT):
                    return None
                h = user32.GetClipboardData(CF_UNICODETEXT)
                if not h:
                    return None
                ptr = kernel32.GlobalLock(h)
                if not ptr:
                    return None
                try:
                    return ctypes.wstring_at(ptr)
                finally:
                    kernel32.GlobalUnlock(h)
            finally:
                user32.CloseClipboard()
        time.sleep(0.03)                    # another app has it open, try again
    return None


def _clip_set(text):
    data = text.encode("utf-16-le") + b"\x00\x00"
    for _ in range(12):
        if user32.OpenClipboard(None):
            try:
                user32.EmptyClipboard()
                if not _put(CF_UNICODETEXT, data):
                    return False
                if _CF_EXCLUDE:
                    _put(_CF_EXCLUDE, b"\x00")
                    _put(_CF_NOHIST, b"\x00\x00\x00\x00")
                    _put(_CF_NOCLOUD, b"\x00\x00\x00\x00")
                return True
            finally:
                user32.CloseClipboard()
        time.sleep(0.03)
    return False


# ---- direction -------------------------------------------------------------
def _line_is_masked(line):
    return bool(REDACTED in line or WORD_TOKEN_RE.search(line) or PLACE_V4_RE.search(line)
                or _FAKE_MAC_RE.search(line) or _FAKE_V6_RE.search(line))


def convert(text, masker, ai_pass=None):
    lines = [ln for ln in text.splitlines() if ln.strip()]
    if not lines:
        return text, "none"
    masked = sum(1 for ln in lines if _line_is_masked(ln))
    if masked * 2 > len(lines):
        out, _, _ = masker.unmask(text)
        return out, "unmask"
    if ai_pass is not None:
        ai_pass(text)                       # let the local AI add person/org/place names first
    out, _ = masker.mask(text)
    return out, "mask"


# ---- UI text (follows the Windows display language, "ui_lang" in the config overrides) ----
_TEXT = {
    "en": {"btn_mask": "🔒  Mask with Kitman", "btn_unmask": "🔓  Restore with Kitman",
           "busy": "Kitman is checking the text", "opening": "Opening",
           "head_mask": "🔒 Masked", "head_unmask": "🔓 Original",
           "copy": "Copy", "paste": "Paste", "open_in": "Open in Kitman  ↗", "close": "Close", "copy_close": "Copy & close",
           "copied": "✓ Copied - paste it with Ctrl+V", "pasted": "Pasted",
           "open_err": "Couldn't open the window:\n",
           "tip": "Kitman - clipboard helper", "tip_paused": "Kitman - paused",
           "m_title": "Kitman clipboard helper", "m_pause": "Pause", "m_resume": "Resume",
           "m_open": "Open Kitman", "m_auto": "Start with Windows", "m_exit": "Exit",
           "hello_t": "Kitman is running",
           "bg_t": "Kitman is still running",
           "bg": "The clipboard button keeps working. Right-click the icon here to exit.",
           "hello": "Copy text (Ctrl+C) and a button shows up next to the cursor.",
           "hello_setup": "Tip: add your organisation's names and domains in Kitman > Settings, "
                          "so they get hidden too."},
    "ar": {"btn_mask": "🔒  تحويل كتمان", "btn_unmask": "🔓  إرجاع كتمان",
           "busy": "كتمان يفحص النص", "opening": "جاري الفتح",
           "head_mask": "🔒 مخفي", "head_unmask": "🔓 أصلي",
           "copy": "نسخ", "paste": "لصق", "open_in": "افتح في كتمان  ↗", "close": "إغلاق", "copy_close": "نسخ وإغلاق",
           "copied": "✓ نُسخ - الصقه بـ Ctrl+V", "pasted": "تم اللصق",
           "open_err": "خطأ في فتح النافذة:\n",
           "tip": "كتمان - رفيق الحافظة", "tip_paused": "كتمان - متوقف مؤقتًا",
           "m_title": "كتمان - رفيق الحافظة", "m_pause": "إيقاف مؤقت", "m_resume": "تشغيل",
           "m_open": "فتح كتمان", "m_auto": "التشغيل مع ويندوز", "m_exit": "خروج",
           "hello_t": "كتمان شغّال",
           "bg_t": "كتمان لسه شغّال",
           "bg": "زر الحافظة يظل يشتغل. كليك يمين على الأيقونة هنا عشان تطلع.",
           "hello": "انسخ أي نص (Ctrl+C) ويطلع لك زر جنب المؤشر.",
           "hello_setup": "نصيحة: أضف اسم جهتك ونطاقاتها من كتمان > الإعدادات عشان تنخفي هي بعد."},
}


def _ui_lang(cfg):
    lang = str(cfg.get("ui_lang", "")).lower()
    if lang in _TEXT:
        return lang
    try:
        return "ar" if (kernel32.GetUserDefaultUILanguage() & 0x3FF) == 0x01 else "en"
    except Exception:
        return "en"


# ---- tray icon (plain Win32, no extra packages, no temp files) --------------
LRESULT = ctypes.c_ssize_t
WNDPROC = ctypes.WINFUNCTYPE(LRESULT, wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)


class _WNDCLASS(ctypes.Structure):
    _fields_ = [("style", wintypes.UINT), ("lpfnWndProc", WNDPROC),
                ("cbClsExtra", ctypes.c_int), ("cbWndExtra", ctypes.c_int),
                ("hInstance", wintypes.HINSTANCE), ("hIcon", wintypes.HICON),
                ("hCursor", wintypes.HANDLE), ("hbrBackground", wintypes.HBRUSH),
                ("lpszMenuName", wintypes.LPCWSTR), ("lpszClassName", wintypes.LPCWSTR)]


class _NOTIFYICONDATA(ctypes.Structure):
    _fields_ = [("cbSize", wintypes.DWORD), ("hWnd", wintypes.HWND), ("uID", wintypes.UINT),
                ("uFlags", wintypes.UINT), ("uCallbackMessage", wintypes.UINT),
                ("hIcon", wintypes.HICON), ("szTip", wintypes.WCHAR * 128),
                ("dwState", wintypes.DWORD), ("dwStateMask", wintypes.DWORD),
                ("szInfo", wintypes.WCHAR * 256), ("uVersion", wintypes.UINT),
                ("szInfoTitle", wintypes.WCHAR * 64), ("dwInfoFlags", wintypes.DWORD),
                ("guidItem", ctypes.c_byte * 16), ("hBalloonIcon", wintypes.HICON)]


shell32 = ctypes.windll.shell32
shell32.Shell_NotifyIconW.argtypes = [wintypes.DWORD, ctypes.POINTER(_NOTIFYICONDATA)]
shell32.Shell_NotifyIconW.restype = wintypes.BOOL
user32.DefWindowProcW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
user32.DefWindowProcW.restype = LRESULT
user32.RegisterClassW.argtypes = [ctypes.POINTER(_WNDCLASS)]
user32.RegisterClassW.restype = wintypes.ATOM
user32.CreateWindowExW.argtypes = [wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD,
                                   ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
                                   wintypes.HWND, wintypes.HMENU, wintypes.HINSTANCE, wintypes.LPVOID]
user32.CreateWindowExW.restype = wintypes.HWND
user32.DestroyWindow.argtypes = [wintypes.HWND]
user32.GetMessageW.argtypes = [ctypes.POINTER(wintypes.MSG), wintypes.HWND, wintypes.UINT, wintypes.UINT]
user32.GetMessageW.restype = wintypes.BOOL
user32.TranslateMessage.argtypes = [ctypes.POINTER(wintypes.MSG)]
user32.DispatchMessageW.argtypes = [ctypes.POINTER(wintypes.MSG)]
user32.DispatchMessageW.restype = LRESULT
user32.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
user32.PostQuitMessage.argtypes = [ctypes.c_int]
user32.RegisterWindowMessageW.argtypes = [wintypes.LPCWSTR]
user32.RegisterWindowMessageW.restype = wintypes.UINT
user32.CreatePopupMenu.restype = wintypes.HMENU
user32.AppendMenuW.argtypes = [wintypes.HMENU, wintypes.UINT, ctypes.c_size_t, wintypes.LPCWSTR]
user32.TrackPopupMenu.argtypes = [wintypes.HMENU, wintypes.UINT, ctypes.c_int, ctypes.c_int,
                                  ctypes.c_int, wintypes.HWND, ctypes.c_void_p]
user32.TrackPopupMenu.restype = ctypes.c_int
user32.DestroyMenu.argtypes = [wintypes.HMENU]
user32.CreateIcon.argtypes = [wintypes.HINSTANCE, ctypes.c_int, ctypes.c_int, wintypes.BYTE,
                              wintypes.BYTE, ctypes.c_char_p, ctypes.c_char_p]
user32.CreateIcon.restype = wintypes.HICON
user32.LoadIconW.argtypes = [wintypes.HINSTANCE, ctypes.c_void_p]
user32.LoadIconW.restype = wintypes.HICON
kernel32.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
kernel32.GetModuleHandleW.restype = wintypes.HMODULE

WM_DESTROY, WM_CLOSE, WM_COMMAND, WM_NULL = 0x0002, 0x0010, 0x0111, 0x0000
WM_LBUTTONDBLCLK, WM_RBUTTONUP, WM_APP = 0x0203, 0x0205, 0x8000
NIM_ADD, NIM_MODIFY, NIM_DELETE = 0, 1, 2
NIF_MESSAGE, NIF_ICON, NIF_TIP, NIF_INFO = 0x1, 0x2, 0x4, 0x10
MF_STRING, MF_GRAYED, MF_CHECKED, MF_SEPARATOR = 0x0, 0x1, 0x8, 0x800
TPM_RIGHTBUTTON, TPM_NONOTIFY, TPM_RETURNCMD = 0x2, 0x80, 0x100
ID_PAUSE, ID_OPEN, ID_EXIT, ID_AUTO, ID_RESTART = 1, 2, 3, 4, 5
WM_KITMAN_QUIT = WM_APP + 2
WM_KITMAN_SHOW = WM_APP + 3
KITMAN_ACK = 0x4B54                      # what a current Kitman answers to WM_KITMAN_SHOW ("KT")
user32.SendMessageTimeoutW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM,
                                       wintypes.UINT, wintypes.UINT, ctypes.POINTER(ctypes.c_size_t)]
user32.SendMessageTimeoutW.restype = LRESULT
user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
user32.GetWindowThreadProcessId.restype = wintypes.DWORD
kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
kernel32.OpenProcess.restype = wintypes.HANDLE
kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
kernel32.WaitForSingleObject.restype = wintypes.DWORD
kernel32.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
user32.FindWindowW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR]
user32.FindWindowW.restype = wintypes.HWND

_RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
_RUN_NAME = "Kitman"
_OLD_RUN_NAMES = ("Kitman Clipboard",)


def _autostart_cmd():
    """Start Kitman hidden next to the clock when Windows starts."""
    if getattr(sys, "frozen", False):
        return f'"{sys.executable}" --tray'
    py = Path(sys.executable)
    pyw = py.with_name("pythonw.exe")
    return f'"{pyw if pyw.exists() else py}" "{HERE / "Kitman.py"}" --tray'


def autostart_enabled():
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _RUN_KEY) as k:
            return bool(winreg.QueryValueEx(k, _RUN_NAME)[0])
    except OSError:
        return False


def set_autostart(on):
    """Per-user Run key - no admin needed, easy to undo from Task Manager > Startup too."""
    import winreg
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _RUN_KEY, 0, winreg.KEY_SET_VALUE) as k:
        for name in _OLD_RUN_NAMES + (() if on else (_RUN_NAME,)):
            try:
                winreg.DeleteValue(k, name)
            except FileNotFoundError:
                pass
        if on:
            winreg.SetValueEx(k, _RUN_NAME, 0, winreg.REG_SZ, _autostart_cmd())


def _make_icon():
    """Kitman's logo at the tray's size, or a drawn orange badge if the file is missing."""
    path = asset("kitman.ico")
    if path:
        size = user32.GetSystemMetrics(49) or 16          # SM_CXSMICON
        h = user32.LoadImageW(None, path, 1, size, size, 0x10)   # IMAGE_ICON, LR_LOADFROMFILE
        if h:
            return h
    n, ss = 32, 4
    rgba = bytearray()
    for y in range(n):
        for x in range(n):
            ring = hole = 0
            for sy in range(ss):
                for sx in range(ss):
                    px, py = x + (sx + .5) / ss, y + (sy + .5) / ss
                    if (px - 16) ** 2 + (py - 16) ** 2 <= 15.2 ** 2:
                        ring += 1
                        top = (px - 16) ** 2 + (py - 12.5) ** 2 <= 4.6 ** 2
                        leg = 12.5 <= py <= 24 and abs(px - 16) <= 1.6 + (py - 12.5) * 0.17
                        if top or leg:
                            hole += 1
            a = ring / ss ** 2
            k = hole / max(ring, 1)
            r = int(0xFF * (1 - k) + 0x1E * k)
            g = int(0xA0 * (1 - k) + 0x1F * k)
            b = int(0x00 * (1 - k) + 0x22 * k)
            rgba += bytes((b, g, r, int(a * 255)))
    mask = bytes(n * n // 8)
    h = user32.CreateIcon(kernel32.GetModuleHandleW(None), n, n, 1, 32, mask, bytes(rgba))
    return h or user32.LoadIconW(None, ctypes.c_void_p(32518))    # fall back to the stock shield


class Tray:
    """Notification-area icon with a small menu. Lives on its own thread."""

    def __init__(self, app):
        self.app = app
        self.hwnd = None
        self._proc = WNDPROC(self._wndproc)      # keep a reference or Windows calls freed memory
        self._recreate = user32.RegisterWindowMessageW("TaskbarCreated")

    def start(self, greet=True):
        self.greet = greet
        threading.Thread(target=self._loop, daemon=True).start()

    def _nid(self, flags):
        nid = _NOTIFYICONDATA()
        nid.cbSize = ctypes.sizeof(_NOTIFYICONDATA)
        nid.hWnd = self.hwnd
        nid.uID = 1
        nid.uFlags = flags
        nid.uCallbackMessage = WM_APP + 1
        nid.hIcon = self.icon
        nid.szTip = self.app.t("tip_paused" if self.app.paused else "tip")
        return nid

    def _add(self, greet=False):
        nid = self._nid(NIF_MESSAGE | NIF_ICON | NIF_TIP)
        shell32.Shell_NotifyIconW(NIM_ADD, ctypes.byref(nid))
        if greet:
            nid = self._nid(NIF_INFO)
            nid.szInfoTitle = self.app.t("hello_t")
            nid.szInfo = self.app.t("hello" if self.app.has_org_lists() else "hello_setup")
            shell32.Shell_NotifyIconW(NIM_MODIFY, ctypes.byref(nid))

    def notify(self, title, text):
        if self.hwnd:
            nid = self._nid(NIF_INFO)
            nid.szInfoTitle = title
            nid.szInfo = text
            shell32.Shell_NotifyIconW(NIM_MODIFY, ctypes.byref(nid))

    def refresh(self):
        if self.hwnd:
            nid = self._nid(NIF_TIP)
            shell32.Shell_NotifyIconW(NIM_MODIFY, ctypes.byref(nid))

    def remove(self):
        if self.hwnd:
            nid = self._nid(0)
            shell32.Shell_NotifyIconW(NIM_DELETE, ctypes.byref(nid))

    def _loop(self):
        try:
            hinst = kernel32.GetModuleHandleW(None)
            wc = _WNDCLASS()
            wc.lpfnWndProc = self._proc
            wc.hInstance = hinst
            wc.lpszClassName = "KitmanTrayWindow"
            user32.RegisterClassW(ctypes.byref(wc))
            self.hwnd = user32.CreateWindowExW(0, "KitmanTrayWindow", "Kitman", 0, 0, 0, 0, 0,
                                               None, None, hinst, None)
            self.icon = _make_icon()
            self._add(greet=getattr(self, "greet", True))
            msg = wintypes.MSG()
            while user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
                user32.TranslateMessage(ctypes.byref(msg))
                user32.DispatchMessageW(ctypes.byref(msg))
        except Exception:
            log_error("tray")

    def _menu(self):
        t = self.app.t
        m = user32.CreatePopupMenu()
        user32.AppendMenuW(m, MF_STRING | MF_GRAYED, 0, t("m_title"))
        user32.AppendMenuW(m, MF_SEPARATOR, 0, None)
        user32.AppendMenuW(m, MF_STRING, ID_PAUSE, t("m_resume" if self.app.paused else "m_pause"))
        user32.AppendMenuW(m, MF_STRING, ID_OPEN, t("m_open"))
        try:
            auto = autostart_enabled()
        except Exception:
            auto = False
        user32.AppendMenuW(m, MF_STRING | (MF_CHECKED if auto else 0), ID_AUTO, t("m_auto"))
        user32.AppendMenuW(m, MF_SEPARATOR, 0, None)
        user32.AppendMenuW(m, MF_STRING, ID_EXIT, t("m_exit"))
        pt = _POINT()
        user32.GetCursorPos(ctypes.byref(pt))
        user32.SetForegroundWindow(self.hwnd)     # without this the menu won't close on outside click
        cmd = user32.TrackPopupMenu(m, TPM_RIGHTBUTTON | TPM_NONOTIFY | TPM_RETURNCMD,
                                    pt.x, pt.y, 0, self.hwnd, None)
        user32.PostMessageW(self.hwnd, WM_NULL, 0, 0)
        user32.DestroyMenu(m)
        if cmd:
            self.app.tray_command(cmd)

    def _wndproc(self, hwnd, msg, wp, lp):
        try:
            if msg == WM_APP + 1:
                ev = lp & 0xFFFF
                if ev == WM_RBUTTONUP:
                    self._menu()
                elif ev == WM_LBUTTONDBLCLK:
                    self.app.tray_command(ID_OPEN)
                return 0
            if msg == WM_KITMAN_SHOW:                # Kitman was started again: show this one instead
                self.app.tray_command(ID_OPEN)
                return KITMAN_ACK                    # tells the new copy we handled it
            if msg == WM_KITMAN_QUIT:                # a newer launch is taking over
                self.app.tray_command(ID_RESTART if wp == 1 else ID_EXIT)
                return KITMAN_ACK
            if msg == self._recreate:                # Explorer restarted - put the icon back
                self._add()
                return 0
            if msg == WM_CLOSE:
                self.remove()
                user32.DestroyWindow(hwnd)
                return 0
            if msg == WM_DESTROY:
                user32.PostQuitMessage(0)
                return 0
        except Exception:
            log_error("tray message")
        return user32.DefWindowProcW(hwnd, msg, wp, lp)


# ---- app -------------------------------------------------------------------
class ClipApp:
    def __init__(self):
        self.masker = Masker(load_config())
        self._cfg_stamp = config_stamp()
        self.shared = SharedMapping(self.masker)
        self.root = None
        self._pending = []
        self._lock = threading.Lock()
        self._suppress = 0
        self._last_seq = 0
        self._float = None
        self._cmds = []
        self.host = {}                           # set by attach(): show_main / exit_app from the main window
        self.paused = False
        self.lang = _ui_lang(self.masker.cfg)
        self.tray = Tray(self)
        # ---- local AI (NER), same engine the GUI uses -----------------------
        self._ner = None            # the loaded model (lazy)
        self._ner_failed = False    # True once we know it can't load (missing model / libs)
        self._ai_limit = 300_000    # skip AI on very large clipboards (keeps it snappy)

    def _ai_pass(self, text):
        """Run the local AI over `text` and register any names it finds, so the
        following mask() hides them too. Safe no-op if AI is off or unavailable."""
        if self._ner_failed or not self.masker.cfg.get("ai_check", True):
            return
        if len(text) > self._ai_limit:
            return
        try:
            if self._ner is None:
                self._ner = LocalNER()          # first time only: loads the ONNX model (~250MB RAM)
            ents = []
            for ln in dict.fromkeys(text.splitlines()):
                if ln.strip():
                    ents.extend(self._ner.line_entities(ln))
            if ents:
                self.masker.add_ai_entities(ents)
                try:
                    self.masker.unify_person_variants()   # link different writings of one person
                except Exception:
                    pass
        except Exception as e:
            # missing model, missing libs, or any runtime error -> fall back to
            # the deterministic engine for the rest of the session, never crash.
            self._ner_failed = True
            print("AI off (deterministic only):", str(e)[:120])

    def t(self, key):
        return _TEXT[self.lang].get(key, _TEXT["en"][key])

    def _reload_settings_if_changed(self):
        """Settings saved in the main app apply here right away - no restart needed."""
        stamp = config_stamp()
        if stamp == self._cfg_stamp:
            return
        self._cfg_stamp = stamp
        fresh = Masker(load_config())
        fresh.ai_terms = self.masker.ai_terms
        fresh.merge_state(json.loads(self.masker.to_json()))      # keep every placeholder handed out so far
        self.masker = fresh
        self.shared.m = fresh
        self.shared.sig = None                                    # re-read the shared file on next pull
        dbg("  settings changed - reloaded")

    def _own_fonts(self):
        from tkinter import font as tkfont
        if not hasattr(self, "_fonts"):
            self._fonts = (tkfont.Font(family="Consolas", size=TEXT_SIZE),
                           tkfont.Font(family="Consolas", size=TEXT_SIZE, weight="bold"))
        return self._fonts

    def _color_text(self, txt, mode, bold_font):
        """Same colours as the main window. Recolours itself after edits."""
        for tag, (_lbl, color) in HL.items():               # dict order = priority
            opts = {"foreground": color}
            if mode == "masked" and tag not in ("secret", "ip_public"):
                opts["font"] = bold_font
            if tag == "secret":
                opts.update(background="#3A1E22", font=bold_font)
            txt.tag_configure(tag, **opts)
        txt.tag_configure("ai", underline=True)
        txt.tag_raise("sel")

        def paint():
            text = bidi.real(txt, txt.get("1.0", "end-1c"))
            for tag in list(HL) + ["ai"]:
                txt.tag_remove(tag, "1.0", "end")
            if len(text) > 300_000:
                return
            try:
                spans = highlight_spans(self.masker, text, mode)
            except RuntimeError:                       # mapping changed mid-read: try again shortly
                txt.after(300, paint)
                return
            if len(spans) > 6000:                      # too many to colour smoothly
                return
            bidi.tag_spans(txt, text, spans)

        pending = {"job": None}

        def on_edit(_e=None):
            if not txt.edit_modified():
                return
            txt.edit_modified(False)
            if pending["job"]:
                txt.after_cancel(pending["job"])
            pending["job"] = txt.after(250, paint)
        paint()
        txt.edit_modified(False)
        txt.bind("<<Modified>>", on_edit)

    def has_org_lists(self):
        """False on a fresh install: nothing org-specific configured yet."""
        try:
            cfg = self.masker.cfg
        except AttributeError:
            return True
        keys = ("domain_keywords", "internal_domains", "internal_cidrs", "identity_terms", "keywords", "person_names",
                "host_names", "user_names", "id_values")
        return any(str(cfg.get(k) or "").strip("[] \n") for k in keys)

    def tray_command(self, cmd):
        with self._lock:                         # handled on the Tk thread in _poll
            self._cmds.append(cmd)

    def _do_command(self, cmd):
        if cmd == ID_PAUSE:
            self.paused = not self.paused
            self.tray.refresh()
        elif cmd == ID_OPEN:
            self._open_main()
        elif cmd == ID_AUTO:
            try:
                set_autostart(not autostart_enabled())
            except Exception:
                log_error("autostart")
        elif cmd == ID_EXIT:
            self.quit()
        elif cmd == ID_RESTART:
            self.quit(force=True)

    def _open_main(self):
        if self.host.get("show_main"):
            self.host["show_main"]()
            return
        import os
        import subprocess
        try:
            if getattr(sys, "frozen", False):
                exe = HERE / "Kitman.exe"
                if exe.exists():
                    os.startfile(str(exe))
                return
            py = Path(sys.executable)
            pyw = py.with_name("pythonw.exe")
            subprocess.Popen([str(pyw if pyw.exists() else py), str(HERE / "Kitman.py")], cwd=str(HERE))
        except Exception:
            log_error("open main app")

    def shutdown(self):
        """Take the icon down (call right before the Tk root goes away)."""
        try:
            self.tray.remove()
            user32.PostMessageW(self.tray.hwnd, WM_CLOSE, 0, 0)
        except Exception:
            pass

    def quit(self, force=False):
        if self.host.get("exit_app"):            # the main window decides (it may ask to save first)
            self.host["exit_app"](force=force)
            return
        self.shutdown()
        self.root.after(150, self.root.destroy)

    def set_clip(self, text):
        self._suppress += 1
        _clip_set(text)

    def _monitor(self):
        self._last_seq = user32.GetClipboardSequenceNumber()
        dbg(f"monitor started, clipboard seq={self._last_seq}")
        while True:
            time.sleep(0.25)
            try:
                seq = user32.GetClipboardSequenceNumber()
                if seq == self._last_seq:
                    continue
                dbg(f"clipboard changed: seq {self._last_seq} -> {seq}")
                self._last_seq = seq
                if self._suppress > 0:
                    self._suppress -= 1
                    dbg("  our own write, skipped")
                    continue
                if self.paused:
                    dbg("  paused, skipped")
                    continue
                text = _clip_get()
                dbg(f"  read: {'nothing' if text is None else f'{len(text)} chars, {len(text.splitlines())} lines'}")
                if not text or not text.strip():
                    continue
                self._reload_settings_if_changed()
                busy = len(text) >= BUSY_MIN_CHARS
                if busy:                                          # long text: show a "working" pill right away
                    with self._lock:
                        self._pending.append(("busy", None, _cursor_pos(), None))
                with self.shared.locked():
                    self.shared.pull()                            # what the main app masked meanwhile
                    converted, direction = convert(text, self.masker, ai_pass=self._ai_pass)
                    if direction == "mask" and converted != text:
                        self.shared.push()
                dbg(f"  direction={direction}, changed={converted != text}"
                    + (f"  shared-map error: {self.shared.error}" if self.shared.error else ""))
                if converted == text or direction == "none":
                    if busy:
                        with self._lock:
                            self._pending.append(("clear", None, None, None))
                    continue
                pos = _cursor_pos()
                dbg(f"  queue button at cursor {pos}")
                with self._lock:
                    self._pending.append((converted, direction, pos, text))
            except Exception:
                log_error("clipboard monitor")
                with self._lock:
                    self._pending.append(("clear", None, None, None))

    def _poll(self):
        with self._lock:
            items, self._pending = self._pending, []
            cmds, self._cmds = self._cmds, []
        for cmd in cmds:
            self._do_command(cmd)
        for converted, direction, pos, original in items:
            try:
                if converted == "busy":
                    self._show_busy(pos)
                elif converted == "clear":
                    self._drop_float()
                else:
                    self._show_float(converted, direction, pos, original)
            except Exception:
                log_error("floating button")
        self.root.after(100, self._poll)

    # ---- small floating button near the cursor -----------------------------
    def _drop_float(self):
        if self._float is not None:
            try:
                self._float.destroy()
            except Exception:
                pass
            self._float = None

    def _place_near(self, win, x, y):
        # keep it fully on-screen even when the cursor is at a screen edge
        win.update_idletasks()
        m = 6
        sw, sh = win.winfo_screenwidth(), win.winfo_screenheight()
        w, h = win.winfo_reqwidth(), win.winfo_reqheight()
        px, py = x + 14, y + 14
        if px + w > sw - m:                 # would overflow right -> flip to the left of the cursor
            px = x - w - 14
        if py + h > sh - m:                 # would overflow bottom -> flip above the cursor
            py = y - h - 14
        px = max(m, min(px, sw - w - m))
        py = max(m, min(py, sh - h - m))
        win.geometry("+%d+%d" % (px, py))
        return px, py, w, h

    def _show_busy(self, pos):
        """Long text takes a moment to check: show where the button will appear, so it doesn't look stuck."""
        import tkinter as tk
        self._drop_float()
        win = tk.Toplevel(self.root)
        self._float = win
        win.withdraw()
        win.overrideredirect(True)
        win.attributes("-alpha", 0.95)
        lbl = tk.Label(win, text="", bg="#2b2b2b", fg="#ffa000", font=("Segoe UI", 10, "bold"), padx=12, pady=5,
                       width=len(self.t("busy")) + 6, anchor="w")      # fixed width so the dots don't make it jump
        lbl.pack()
        base = self.t("busy")
        frames = ["◐", "◓", "◑", "◒"]

        def spin(i=0):
            if not win.winfo_exists():
                return
            lbl.configure(text=f"{frames[i % 4]}  {base}{'.' * (i % 4)}")
            win.after(150, spin, i + 1)
        spin()
        self._place_near(win, *pos)
        _overlay(win)
        win.after(90_000, lambda: (win.winfo_exists() and self._float is win and self._drop_float()))

    def _show_float(self, converted, direction, pos, original=None):
        import tkinter as tk
        if self._float is not None:
            try:
                self._float.destroy()
            except Exception:
                pass
        OR = "#ffa000"
        win = tk.Toplevel(self.root)
        self._float = win
        win.withdraw()
        win.overrideredirect(True)
        win.attributes("-alpha", 0.95)
        x, y = pos
        label = self.t("btn_mask" if direction == "mask" else "btn_unmask")

        def go():
            # big texts take a moment to colour in the window: say so on the button first
            try:
                b.configure(text="⏳  " + self.t("opening") + "...", state="disabled", cursor="watch",
                            disabledforeground="black")
                win.update()
            except Exception:
                pass
            try:
                win.destroy()
            except Exception:
                pass
            self._float = None
            try:
                self._show(converted, direction, pos, original)
            except Exception as e:
                log_error("review window")
                user32.MessageBoxW(0, self.t("open_err") + str(e), "Kitman", 0x10)

        over = {"v": False}
        b = tk.Button(win, text=label, bg=OR, fg="black", font=("Segoe UI", 10, "bold"), relief="flat",
                      padx=12, pady=5, cursor="hand2", command=go, activebackground="#ffb733")
        b.pack()
        b.bind("<Enter>", lambda e: over.__setitem__("v", True))
        b.bind("<Leave>", lambda e: over.__setitem__("v", False))
        px, py, w, h = self._place_near(win, x, y)
        sw, sh = win.winfo_screenwidth(), win.winfo_screenheight()
        hwnd = _overlay(win)
        dbg(f"  button shown at {px},{py} size {w}x{h} screen {sw}x{sh} hwnd={hwnd}")

        # dismiss when the user clicks elsewhere (but never while the mouse is on the button)
        def watch():
            if not win.winfo_exists():
                return
            try:
                if (user32.GetAsyncKeyState(0x01) & 0x8000) and not over["v"]:
                    win.destroy()
                    self._float = None
                    return
            except Exception:
                pass
            win.after(80, watch)
        win.after(500, watch)
        win.after(6000, lambda: (win.winfo_exists() and win.destroy()))

    # ---- review window (floating overlay, custom chrome) -------------------
    def _show(self, text, direction, pos=None, original=None):
        BG, FG, OR, BOX, SEP = "#1e1e1e", "#eeeeee", "#ffa000", "#2a2a2a", "#555555"
        head = self.t("head_mask" if direction == "mask" else "head_unmask")
        win = tk.Toplevel(self.root)
        win.withdraw()
        win.overrideredirect(True)                 # custom thin header instead of the white title bar
        win.configure(bg=BG)
        win.attributes("-alpha", 0.93)

        bar = tk.Frame(win, bg=BG, height=26)
        bar.pack(fill="x")
        bar.pack_propagate(False)
        tk.Frame(win, bg=SEP, height=1).pack(fill="x")          # separator header/body

        frame = tk.Frame(win, bg=BG)
        frame.pack(fill="both", expand=True, padx=12, pady=(8, 0))
        scroller = _Scroller(frame, dark=BG)
        scroller.pack(side="right", fill="y")
        mono, mono_bold = self.host.get("fonts") or self._own_fonts()
        # height=3 is only the minimum it asks for - it still fills the window. Asking for the
        # default 24 lines pushed the Copy / Close buttons out of view.
        txt = tk.Text(frame, wrap="word", bg=BOX, fg=FG, insertbackground=FG, font=mono, height=3,
                      relief="flat", padx=10, pady=10, yscrollcommand=scroller.set, bd=0,
                      highlightthickness=0)
        txt.pack(side="left", fill="both", expand=True)
        scroller.command = txt.yview
        txt.insert("1.0", bidi.show(txt, text))      # Arabic lines read right to left on screen
        bidi.tag_rtl(txt)
        bidi.wire(txt)
        self._color_text(txt, "masked" if direction == "mask" else "raw", mono_bold)

        # zoom: Ctrl + wheel / touchpad pinch over the window, Ctrl + / - / 0 when it has focus
        def zoom(step):
            if self.host.get("zoom"):
                self.host["zoom"](step)              # shared with the main window
            else:
                lo, hi = TEXT_SIZE_RANGE
                size = TEXT_SIZE if step == 0 else max(lo, min(hi, int(mono.cget("size")) + step))
                mono.configure(size=size)
                mono_bold.configure(size=size)
                bidi.resize(size)
            return "break"

        def on_wheel(e):
            return zoom(1 if e.delta > 0 else -1)

        def on_key(e):
            step = _VK_ZOOM.get(e.keycode)
            return zoom(step) if step is not None else None
        for w in (win, txt, frame):
            w.bind("<Control-MouseWheel>", on_wheel)
        txt.bind("<Control-KeyPress>", on_key)

        status = tk.Label(win, text="", bg=BG, fg="#5fd35f", font=("Segoe UI", 10, "bold"))
        status.pack(side="left", padx=16, pady=10)
        hwnd_box = {}

        def do_copy(close=False):
            self.set_clip(bidi.real(txt, txt.get("1.0", "end-1c")))
            status.config(text=self.t("copied"))
            if close:
                win.after(450, win.destroy)

        def do_paste():
            c = _clip_get()
            if c:
                try:
                    txt.insert("insert", c)
                except Exception:
                    txt.insert("end", c)
                status.config(text=self.t("pasted"))

        # ---- header: close + copy/paste (left),  title (right) ----
        tk.Button(bar, text="✕", bg=BG, fg="#999999", relief="flat", bd=0, font=("Segoe UI", 11),
                  command=win.destroy, cursor="hand2", activebackground="#c0392b",
                  activeforeground="white").pack(side="left", padx=(6, 4))
        tk.Button(bar, text=self.t("copy"), bg=BG, fg="#dddddd", relief="flat", bd=0, font=("Segoe UI", 9),
                  command=lambda: do_copy(False), cursor="hand2", activebackground="#333333",
                  activeforeground=OR).pack(side="left", padx=3)
        tk.Button(bar, text=self.t("paste"), bg=BG, fg="#dddddd", relief="flat", bd=0, font=("Segoe UI", 9),
                  command=do_paste, cursor="hand2", activebackground="#333333",
                  activeforeground=OR).pack(side="left", padx=3)
        hlbl = tk.Label(bar, text=head, bg=BG, fg=OR, font=("Segoe UI", 9, "bold"))
        hlbl.pack(side="right", padx=10)
        if self.host.get("open_text") and original is not None:
            def open_in_main():
                win.destroy()
                self.host["open_text"](original, direction)
            ob = tk.Label(bar, text=self.t("open_in"), bg="#2b2b2b", fg=OR, font=("Segoe UI", 9),
                          padx=10, pady=1, cursor="hand2")
            ob.pack(side="right", padx=(0, 4), pady=3)
            ob.bind("<Button-1>", lambda e: open_in_main())
            ob.bind("<Enter>", lambda e: ob.config(bg="#3a3a3a"))
            ob.bind("<Leave>", lambda e: ob.config(bg="#2b2b2b"))

        def _mv_start(e):
            win._dx, win._dy = e.x_root - win.winfo_x(), e.y_root - win.winfo_y()

        def _mv(e):
            win.geometry("+%d+%d" % (e.x_root - win._dx, e.y_root - win._dy))
        for wgt in (bar, hlbl):
            wgt.bind("<Button-1>", _mv_start)
            wgt.bind("<B1-Motion>", _mv)

        # ---- bottom buttons ----
        btns = tk.Frame(win, bg=BG)
        btns.pack(side="right", padx=14, pady=10)
        tk.Button(btns, text=self.t("close"), command=win.destroy, bg=BOX, fg=FG, font=("Segoe UI", 10),
                  width=8, relief="flat").pack(side="right", padx=5)
        tk.Button(btns, text=self.t("copy_close"), command=lambda: do_copy(True), bg="#3a7a3a", fg="white",
                  font=("Segoe UI", 10, "bold"), width=11, relief="flat").pack(side="right", padx=5)

        win.bind("<Escape>", lambda e: win.destroy())
        win.bind("<Control-Return>", lambda e: do_copy(True))

        k = win.winfo_fpixels("1i") / 96          # 1.0 at 100%, 2.0 on a 200% screen
        w, h = int(600 * k), int(380 * k)
        sw, sh = win.winfo_screenwidth(), win.winfo_screenheight()
        px, py = pos if pos else (sw // 2, sh // 3)
        x = min(max(px, 10), sw - w - 10)
        y = min(max(py, 10), sh - h - 10)
        win.geometry("%dx%d+%d+%d" % (w, h, x, y))

        hwnd = _overlay(win)
        hwnd_box["h"] = hwnd
        txt.bind("<Button-1>", lambda e: user32.SetForegroundWindow(hwnd) if hwnd else None, add="+")

    def attach(self, root, show_main=None, exit_app=None, greet=False, open_text=None,
               fonts=None, zoom=None):
        """Run inside the main Kitman window: same process, one icon, one button to start."""
        self.root = root
        self.host = {"show_main": show_main, "exit_app": exit_app, "open_text": open_text,
                     "fonts": fonts, "zoom": zoom}
        dbg(f"attach: python {sys.version.split()[0]}  exe={sys.executable}  frozen={getattr(sys, 'frozen', False)}")
        threading.Thread(target=self._monitor, daemon=True).start()
        self.tray.start(greet)
        self.root.after(100, self._poll)
        return self

    def run(self):
        import tkinter as tk
        self.root = tk.Tk()
        self.root.withdraw()
        dbg(f"start: python {sys.version.split()[0]}  exe={sys.executable}  frozen={getattr(sys, 'frozen', False)}")
        dbg(f"  tk {self.root.tk.call('info', 'patchlevel')}  scaling={self.root.tk.call('tk', 'scaling')}  "
            f"screen={self.root.winfo_screenwidth()}x{self.root.winfo_screenheight()}  lang={self.lang}")
        threading.Thread(target=self._monitor, daemon=True).start()
        self.tray.start()
        self.root.after(100, self._poll)
        try:
            self.root.mainloop()
        finally:
            self.tray.remove()


def _selftest():
    print("==== Kitman self-test ====")
    print("1) clipboard API          : OK")
    ok = _clip_set("kitman_test_123") and (_clip_get() == "kitman_test_123")
    print("2) clipboard write/read   :", "OK" if ok else "FAIL")
    m = Masker(load_config())
    sample = "process on DC01 contacted 10.44.1.5 user CORP\\j.doe"
    out, d = convert(sample, m)
    print("3) masking works          :", "OK" if out != sample else "FAIL", "->", out)
    back, _ = convert(out, m)
    print("4) unmask (restore) works :", "OK" if back == sample else "FAIL")
    print("==========================")


def _stop_other_instances():
    """Close any other running copy: politely through its tray window first,
    then by force (covers older builds that had no tray icon). Our own parent is
    skipped: the py / venv launcher stays alive as it, and killing it kills us."""
    hwnd = user32.FindWindowW("KitmanTrayWindow", None)
    if hwnd:
        user32.PostMessageW(hwnd, WM_KITMAN_QUIT, 0, 0)
        for _ in range(30):
            time.sleep(0.1)
            if not user32.FindWindowW("KitmanTrayWindow", None):
                return
    import os
    import subprocess
    ps = ("Get-CimInstance Win32_Process | Where-Object { "
          "($_.CommandLine -like '*kitman_shortcut*' -or $_.CommandLine -like '*kitman_clip*' -or $_.CommandLine -like '*Kitman.py*' "
          "-or $_.Name -like 'Kitman*.exe') "
          f"-and $_.ProcessId -ne {os.getpid()} -and $_.ProcessId -ne {os.getppid()} }} | "
          "ForEach-Object { Stop-Process -Id $_.ProcessId -Force }")
    try:
        subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", ps],
                       creationflags=0x08000000, timeout=20)     # CREATE_NO_WINDOW
    except Exception:
        log_error("stop other instances")


def _wait_process(pid, ms):
    """True once the process is gone (or was never there)."""
    h = kernel32.OpenProcess(0x00100000 | 0x0001, False, pid)        # SYNCHRONIZE | PROCESS_TERMINATE
    if not h:
        return True
    try:
        return kernel32.WaitForSingleObject(h, ms) == 0                # WAIT_OBJECT_0
    finally:
        kernel32.CloseHandle(h)


def _kill_process(pid):
    h = kernel32.OpenProcess(0x00100000 | 0x0001, False, pid)
    if h:
        try:
            kernel32.TerminateProcess(h, 1)
            kernel32.WaitForSingleObject(h, 2000)
        finally:
            kernel32.CloseHandle(h)


def claim_instance():
    """Starting Kitman while it's already running restarts it: the running copy is
    asked to close (no questions), and stopped by force if it doesn't within a few
    seconds. Always returns True - this process carries on."""
    kernel32.CreateMutexW(None, False, "Kitman_Clipboard_SingleInstance")
    if kernel32.GetLastError() != ERROR_ALREADY_EXISTS:
        return True
    hwnd = user32.FindWindowW("KitmanTrayWindow", None)
    if not hwnd:
        _stop_other_instances()                  # very old copy without a tray icon
        return True
    pid = wintypes.DWORD(0)
    user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
    answer = ctypes.c_size_t(0)
    user32.SendMessageTimeoutW(hwnd, WM_KITMAN_QUIT, 1, 0, 0x0002, 1500, ctypes.byref(answer))  # SMTO_ABORTIFHUNG
    if pid.value and pid.value != os.getpid() and not _wait_process(pid.value, 3000):
        _kill_process(pid.value)                 # stuck: don't keep the user waiting
    return True


def main():
    """Starting the helper on its own just starts Kitman hidden next to the clock."""
    if "--test" in sys.argv:
        _selftest()
        return
    import Kitman
    Kitman.run_gui(start_hidden=True, clip_mod=sys.modules[__name__])


if __name__ == "__main__":
    main()
