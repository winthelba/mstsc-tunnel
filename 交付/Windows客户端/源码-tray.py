# -*- coding: utf-8 -*-
"""
纯 ctypes 实现的 Windows 系统托盘（不依赖 pystray / Pillow）

为什么自己写：
    打包体积几乎不增加、不引入第三方库故障点、图标可以运行时用 GDI 画。

原理：
    建一个隐藏的消息窗口（窗口类名 TrayIconWindow），
    用 Shell_NotifyIconW 注册托盘图标，右键菜单用 CreatePopupMenu 系列 API。
    Windows 发来的消息通过窗口过程接收，再转成回调，交给 tkinter 主线程处理。
"""

import ctypes
import ctypes.wintypes as wt
import os
import sys
import threading

WM_APP = 0x8000
WM_TRAYICON = WM_APP + 1        # 自定义：托盘图标消息
WM_COMMAND = 0x0111
WM_DESTROY = 0x0002

NIM_ADD = 0
NIM_MODIFY = 1
NIM_DELETE = 2

NIF_MESSAGE = 0x01
NIF_ICON = 0x02
NIF_TIP = 0x04

NIIF_INFO = 0x01

MF_STRING = 0x0000
MF_SEPARATOR = 0x0800
MF_GRAYED = 0x0001
MF_CHECKED = 0x0008

TPM_RIGHTBUTTON = 0x0002
TPM_NONOTIFY = 0x0080
TPM_RETURNCMD = 0x0100

WM_LBUTTONUP = 0x0202
WM_LBUTTONDBLCLK = 0x0203
WM_RBUTTONUP = 0x0205
WM_CONTEXTMENU = 0x007B


class NOTIFYICONDATA(ctypes.Structure):
    _fields_ = [
        ("cbSize", wt.DWORD),
        ("hWnd", wt.HWND),
        ("uID", wt.UINT),
        ("uFlags", wt.UINT),
        ("uCallbackMessage", wt.UINT),
        ("hIcon", wt.HICON),
        ("szTip", wt.WCHAR * 128),
        ("dwState", wt.DWORD),
        ("dwStateMask", wt.DWORD),
        ("szInfo", wt.WCHAR * 256),
        ("uVersion", wt.UINT),
        ("szInfoTitle", wt.WCHAR * 64),
        ("dwInfoFlags", wt.DWORD),
        ("guidItem", ctypes.c_byte * 16),
        ("hBalloonIcon", wt.HICON),
    ]


WNDPROC = ctypes.WINFUNCTYPE(ctypes.c_void_p, wt.HWND, wt.UINT, wt.WPARAM, wt.LPARAM)

# ===========================================================================
# 关键：所有 Win32 API 必须显式声明 argtypes / restype。
# ctypes 默认把返回值当成 c_int（32 位有符号），在 64 位 Windows 上会把
# HWND / HMENU / HICON / HDC / HBITMAP / HBRUSH / HPEN 这些指针截断，
# 后续再传给别的 API 就是非法句柄，触发 access violation 直接破坏进程。
# 这是「窗口打不开 + 程序退不出」的真正根因，务必保留下方全部声明。
# ===========================================================================
_user32 = ctypes.windll.user32
_gdi32 = ctypes.windll.gdi32
_kernel32 = ctypes.windll.kernel32
_shell32 = ctypes.windll.shell32

# 通用指针 / 句柄类型
LPVOID = ctypes.c_void_p
HANDLE = LPVOID

def _sig(fn, argtypes, restype):
    """给一个 Win32 函数绑定签名。"""
    fn.argtypes = argtypes
    fn.restype = restype

# --- user32 ---------------------------------------------------------------
_sig(_user32.DefWindowProcW, [wt.HWND, wt.UINT, wt.WPARAM, wt.LPARAM], LPVOID)
_sig(_user32.SendMessageW, [wt.HWND, wt.UINT, wt.WPARAM, wt.LPARAM], LPVOID)
_sig(_user32.PostMessageW, [wt.HWND, wt.UINT, wt.WPARAM, wt.LPARAM], wt.BOOL)
_sig(_user32.RegisterClassW, [LPVOID], wt.ATOM)
_sig(_user32.CreateWindowExW,
     [wt.DWORD, wt.LPCWSTR, wt.LPCWSTR, wt.DWORD,
      ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
      wt.HWND, wt.HMENU, wt.HINSTANCE, LPVOID], wt.HWND)
_sig(_user32.DestroyWindow, [wt.HWND], wt.BOOL)
_sig(_user32.GetDC, [wt.HWND], wt.HDC)
_sig(_user32.ReleaseDC, [wt.HWND, wt.HDC], ctypes.c_int)
_sig(_user32.FillRect, [wt.HDC, LPVOID, wt.HBRUSH], ctypes.c_int)
_sig(_user32.CreatePopupMenu, [], wt.HMENU)
_sig(_user32.DestroyMenu, [wt.HMENU], wt.BOOL)
_sig(_user32.AppendMenuW, [wt.HMENU, wt.UINT, wt.UINT, wt.LPCWSTR], wt.BOOL)
_sig(_user32.TrackPopupMenu,
     [wt.HMENU, wt.UINT, ctypes.c_int, ctypes.c_int, ctypes.c_int,
      wt.HWND, LPVOID], wt.BOOL)
_sig(_user32.GetCursorPos, [LPVOID], wt.BOOL)
_sig(_user32.SetForegroundWindow, [wt.HWND], wt.BOOL)
_sig(_user32.GetMessageW, [LPVOID, wt.HWND, wt.UINT, wt.UINT], ctypes.c_long)
_sig(_user32.TranslateMessage, [LPVOID], wt.BOOL)
_sig(_user32.DispatchMessageW, [LPVOID], LPVOID)
_sig(_user32.PostQuitMessage, [ctypes.c_int], None)
_sig(_user32.DestroyIcon, [wt.HICON], wt.BOOL)
_sig(_user32.CreateIconIndirect, [LPVOID], wt.HICON)
_sig(_user32.GetSystemMetrics, [ctypes.c_int], ctypes.c_int)

# --- gdi32 ----------------------------------------------------------------
_sig(_gdi32.CreateCompatibleDC, [wt.HDC], wt.HDC)
_sig(_gdi32.DeleteDC, [wt.HDC], wt.BOOL)
_sig(_gdi32.CreateCompatibleBitmap, [wt.HDC, ctypes.c_int, ctypes.c_int], wt.HBITMAP)
_sig(_gdi32.CreateBitmap,
     [ctypes.c_int, ctypes.c_int, wt.UINT, wt.UINT, LPVOID], wt.HBITMAP)
_sig(_gdi32.SelectObject, [wt.HDC, HANDLE], HANDLE)
_sig(_gdi32.DeleteObject, [HANDLE], wt.BOOL)
_sig(_gdi32.CreateSolidBrush, [wt.COLORREF], wt.HBRUSH)
_sig(_gdi32.CreatePen, [ctypes.c_int, ctypes.c_int, wt.COLORREF], wt.HPEN)
_sig(_gdi32.GetStockObject, [ctypes.c_int], HANDLE)
_sig(_gdi32.Rectangle,
     [wt.HDC, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int], wt.BOOL)
_sig(_gdi32.MoveToEx, [wt.HDC, ctypes.c_int, ctypes.c_int, LPVOID], wt.BOOL)
_sig(_gdi32.LineTo, [wt.HDC, ctypes.c_int, ctypes.c_int], wt.BOOL)

# --- kernel32 -------------------------------------------------------------
_sig(_kernel32.GetModuleHandleW, [wt.LPCWSTR], wt.HMODULE)
_sig(_kernel32.GetLastError, [], wt.DWORD)

# --- shell32 --------------------------------------------------------------
_sig(_shell32.Shell_NotifyIconW, [wt.UINT, LPVOID], wt.BOOL)


class WNDCLASS(ctypes.Structure):
    _fields_ = [
        ("style", wt.UINT),
        ("lpfnWndProc", WNDPROC),
        ("cbClsExtra", ctypes.c_int),
        ("cbWndExtra", ctypes.c_int),
        ("hInstance", wt.HINSTANCE),
        ("hIcon", wt.HICON),
        ("hCursor", wt.HANDLE),
        ("hbrBackground", wt.HBRUSH),
        ("lpszMenuName", wt.LPCWSTR),
        ("lpszClassName", wt.LPCWSTR),
    ]


def make_icon_image(size=32):
    """运行时画一个图标（蓝底 + 白色显示器轮廓），返回 (color, mask) 位图。

    不依赖 Pillow，纯 GDI 绘制，保证打包后也不缺资源。
    """
    user32 = ctypes.windll.user32
    gdi32 = ctypes.windll.gdi32

    hdc = user32.GetDC(0)
    mdc = gdi32.CreateCompatibleDC(hdc)
    color = gdi32.CreateCompatibleBitmap(hdc, size, size)
    gdi32.SelectObject(mdc, color)

    # 背景：深蓝
    brush = gdi32.CreateSolidBrush(0x00885A1E)   # BGR
    rect = wt.RECT(0, 0, size, size)
    user32.FillRect(mdc, ctypes.byref(rect), brush)
    gdi32.DeleteObject(brush)

    # 白色显示器外框（空心矩形用 gdi32.Rectangle，注意是 gdi32 不是 user32）
    pen = gdi32.CreatePen(0, max(2, size // 12), 0x00FFFFFF)
    gdi32.SelectObject(mdc, pen)
    null_brush = gdi32.GetStockObject(5)          # NULL_BRUSH
    gdi32.SelectObject(mdc, null_brush)
    m = max(4, size // 5)
    gdi32.Rectangle(mdc, m, m - 2, size - m, size - m - 3)
    # 底座
    gdi32.MoveToEx(mdc, size // 2, size - m - 3, None)
    gdi32.LineTo(mdc, size // 2, size - m + 1)
    gdi32.MoveToEx(mdc, size // 3, size - m + 1, None)
    gdi32.LineTo(mdc, size * 2 // 3, size - m + 1)
    gdi32.DeleteObject(pen)

    # 生成单色掩码（全不透明）
    mask_bits = ctypes.create_string_buffer(((size + 15) // 16) * 2 * size)
    mask = gdi32.CreateBitmap(size, size, 1, 1, mask_bits)

    gdi32.DeleteDC(mdc)
    user32.ReleaseDC(0, hdc)
    return color, mask


def create_icon(size=32):
    """把位图转成 HICON。"""
    user32 = ctypes.windll.user32
    gdi32 = ctypes.windll.gdi32
    color, mask = make_icon_image(size)
    ICONINFO = type("ICONINFO", (ctypes.Structure,), {
        "_fields_": [("fIcon", wt.BOOL), ("xHotspot", wt.DWORD),
                     ("yHotspot", wt.DWORD), ("hbmMask", wt.HBITMAP),
                     ("hbmColor", wt.HBITMAP)]})
    ii = ICONINFO()
    ii.fIcon = 1
    ii.hbmMask = mask
    ii.hbmColor = color
    hicon = user32.CreateIconIndirect(ctypes.byref(ii))
    gdi32.DeleteObject(color)
    gdi32.DeleteObject(mask)
    return hicon


class TrayIcon:
    """系统托盘图标。

    用法：
        tray = TrayIcon("提示文字", on_show=..., on_toggle=..., on_exit=...)
        tray.set_tooltip("新文字")
        tray.set_state_online(True)
        tray.destroy()

    回调都在「后台消息循环线程」里触发，调用方需自行转到 UI 线程
    （tkinter 里用 root.after(0, ...)）。
    """

    CLASS_NAME = "MstscTunnelTrayWnd"

    def __init__(self, tooltip="远程桌面隧道", on_show=None, on_toggle=None,
                 on_exit=None, on_about=None):
        self.tooltip = tooltip[:120]
        self.on_show = on_show
        self.on_toggle = on_toggle
        self.on_exit = on_exit
        self.on_about = on_about
        self.online = False
        self.hwnd = None
        self.hicon = None
        self._ready = threading.Event()
        self._thread = None
        self._nid = None
        self._menu_connected = False
        self._wndproc_ref = None   # 必须保住引用，否则回调被回收会崩

    # -- 对外 API ------------------------------------------------------
    def start(self, timeout=6.0):
        if os.name != "nt":
            return False
        self._thread = threading.Thread(target=self._run, daemon=True,
                                        name="tray")
        self._thread.start()
        return self._ready.wait(timeout) and self.hwnd is not None

    def set_tooltip(self, text, notify=False):
        if not self.hwnd:
            return
        self.tooltip = text[:120]
        self._nid.szTip = self.tooltip
        self._nid.uFlags = NIF_TIP | NIF_ICON | NIF_MESSAGE
        ctypes.windll.shell32.Shell_NotifyIconW(NIM_MODIFY, ctypes.byref(self._nid))

    def set_state_online(self, online):
        self.online = bool(online)
        self.set_tooltip("%s —— %s" % (self.tooltip.split(" —— ")[0],
                                       "已连接" if online else "未连接"))

    def balloon(self, title, text, timeout_ms=6000):
        """弹个气泡通知（Win10/11 会变成右下角通知）。"""
        if not self.hwnd or self._nid is None:
            return False
        try:
            nid = NOTIFYICONDATA()
            nid.cbSize = ctypes.sizeof(NOTIFYICONDATA)
            nid.hWnd = self.hwnd
            nid.uID = 1
            nid.uFlags = NIF_INFO | NIF_ICON
            nid.hIcon = self.hicon
            nid.szInfoTitle = str(title)[:60]
            nid.szInfo = str(text)[:250]
            nid.dwInfoFlags = NIIF_INFO
            return bool(ctypes.windll.shell32.Shell_NotifyIconW(
                NIM_MODIFY, ctypes.byref(nid)))
        except Exception:
            return False

    def destroy(self):
        if not self.hwnd:
            return
        try:
            ctypes.windll.shell32.Shell_NotifyIconW(NIM_DELETE, ctypes.byref(self._nid))
        except Exception:
            pass
        try:
            ctypes.windll.user32.PostMessageW(self.hwnd, WM_DESTROY, 0, 0)
        except Exception:
            pass
        if self.hicon:
            try:
                ctypes.windll.user32.DestroyIcon(self.hicon)
            except Exception:
                pass
            self.hicon = None
        self.hwnd = None

    # -- 内部 ----------------------------------------------------------
    def _run(self):
        try:
            self._create_window()
            self._add_icon()
            self._ready.set()
            self._message_loop()
        except Exception as exc:
            log_safe("托盘创建失败：%s" % exc)
            self._ready.set()
        finally:
            self._remove_icon_quiet()

    def _create_window(self):
        user32 = ctypes.windll.user32
        kernel32 = ctypes.windll.kernel32
        hinst = kernel32.GetModuleHandleW(None)

        self._wndproc_ref = WNDPROC(self._wndproc)
        wc = WNDCLASS()
        wc.style = 0
        wc.lpfnWndProc = self._wndproc_ref
        wc.cbClsExtra = 0
        wc.cbWndExtra = 0
        wc.hInstance = hinst
        wc.hIcon = None
        wc.hCursor = None
        wc.hbrBackground = None
        wc.lpszMenuName = None
        wc.lpszClassName = self.CLASS_NAME
        user32.RegisterClassW(ctypes.byref(wc))

        # 消息窗口：不可见，只用来收托盘消息
        self.hwnd = user32.CreateWindowExW(
            0, self.CLASS_NAME, "mstsc-tunnel-tray", 0,
            0, 0, 0, 0, None, None, hinst, None)
        if not self.hwnd:
            raise RuntimeError("CreateWindowExW 失败，错误码 %s"
                               % kernel32.GetLastError())

    def _add_icon(self):
        self.hicon = create_icon(32)
        nid = NOTIFYICONDATA()
        nid.cbSize = ctypes.sizeof(NOTIFYICONDATA)
        nid.hWnd = self.hwnd
        nid.uID = 1
        nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP
        nid.uCallbackMessage = WM_TRAYICON
        nid.hIcon = self.hicon
        nid.szTip = self.tooltip
        self._nid = nid
        if not ctypes.windll.shell32.Shell_NotifyIconW(NIM_ADD, ctypes.byref(nid)):
            raise RuntimeError("Shell_NotifyIconW 添加图标失败")

    def _remove_icon_quiet(self):
        if self._nid is not None:
            try:
                ctypes.windll.shell32.Shell_NotifyIconW(
                    NIM_DELETE, ctypes.byref(self._nid))
            except Exception:
                pass
            self._nid = None

    def _message_loop(self):
        user32 = ctypes.windll.user32
        msg = wt.MSG()
        while user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
            user32.TranslateMessage(ctypes.byref(msg))
            user32.DispatchMessageW(ctypes.byref(msg))

    def _fire(self, cb):
        if cb:
            try:
                cb()
            except Exception as exc:
                log_safe("托盘回调出错：%s" % exc)

    def _wndproc(self, hwnd, msg, wparam, lparam):
        user32 = ctypes.windll.user32

        if msg == WM_TRAYICON:
            event = lparam & 0xFFFF
            if event in (WM_LBUTTONUP, WM_LBUTTONDBLCLK):
                self._fire(self.on_show)
            elif event in (WM_RBUTTONUP, WM_CONTEXTMENU):
                self._show_menu()
            return 0

        if msg == WM_COMMAND:
            cmd = wparam & 0xFFFF
            if cmd == 1:
                self._fire(self.on_show)
            elif cmd == 2:
                self._fire(self.on_toggle)
            elif cmd == 3:
                self._fire(self.on_about)
            elif cmd == 9:
                self._fire(self.on_exit)
            return 0

        if msg == WM_DESTROY:
            self._remove_icon_quiet()
            user32.PostQuitMessage(0)
            return 0

        return _user32.DefWindowProcW(hwnd, msg, wparam, lparam)

    def _show_menu(self):
        user32 = ctypes.windll.user32
        menu = user32.CreatePopupMenu()
        try:
            user32.AppendMenuW(menu, MF_STRING, 1, "显示主窗口")
            user32.AppendMenuW(menu, MF_STRING, 2,
                               ("断开隧道" if self.online else "连接"))
            user32.AppendMenuW(menu, MF_SEPARATOR, 0, None)
            user32.AppendMenuW(menu, MF_STRING, 3, "关于")
            user32.AppendMenuW(menu, MF_SEPARATOR, 0, None)
            user32.AppendMenuW(menu, MF_STRING, 9, "退出")

            pt = wt.POINT()
            user32.GetCursorPos(ctypes.byref(pt))
            # 必须把窗口设到前台，否则菜单点外面不会消失
            user32.SetForegroundWindow(self.hwnd)
            cmd = user32.TrackPopupMenu(
                menu, TPM_RIGHTBUTTON | TPM_RETURNCMD | TPM_NONOTIFY,
                pt.x, pt.y, 0, self.hwnd, None)
            _user32.PostMessageW(self.hwnd, 0, 0, 0)   # WM_NULL，修菜单不消失bug
            if cmd:
                _user32.SendMessageW(self.hwnd, WM_COMMAND, cmd, 0)
        finally:
            user32.DestroyMenu(menu)


def log_safe(text):
    """托盘线程里安全写日志（不依赖全局 logger，避免循环引用）。"""
    try:
        from mstsc_tunnel import log_line  # type: ignore
        log_line(text)
    except Exception:
        pass


def available():
    return os.name == "nt"
