#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
mstsc-tunnel —— 把本机远程桌面(mstsc/3389)通过 SSH 反向隧道送到公网服务器

数据流向：
    本机 127.0.0.1:3389 ──(本程序建立的 SSH 反向隧道，加密)──> 服务器 127.0.0.1:<隧道口>
                                                                    │ 服务器上的 mstsc-relay 中继
    其他电脑 mstsc ──> 服务器公网IP:<转发端口> ─────────────────────┘

界面用 tkinter（Python 自带），SSH 用 paramiko，配置存 JSON，
密码用 Windows DPAPI 加密后落盘，开机自启用注册表 Run 项。
"""

import base64
import ctypes
import ctypes.wintypes
import json
import os
import queue
import socket
import subprocess
import sys
import threading
import time
import traceback

APP_NAME = "mstsc-tunnel"
APP_TITLE = "远程桌面隧道客户端"
APP_VERSION = "2.3.0"
RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
# 隧道偏移：隧道口 = 转发口 + TUNNEL_OFFSET。v2.3.0 起由 10000 改为 1000
# （转发口 12583 的隧道口从 22583→13583，避开 225xx 段的遗留隧道占用）。
# 注意：这是与服务端 mstsc_relay 的协议常量，两端必须一致，否则隧道不通。
TUNNEL_OFFSET = 1000

CONFIG_DIR = os.path.join(os.environ.get("APPDATA") or os.path.expanduser("~"),
                          APP_NAME)
CONFIG_PATH = os.path.join(CONFIG_DIR, "config.json")
LOG_PATH = os.path.join(CONFIG_DIR, "client.log")


# ---------------------------------------------------------------------------
# 日志
# ---------------------------------------------------------------------------
class Log:
    def __init__(self, path):
        self.path = path
        self.lock = threading.Lock()
        try:
            os.makedirs(os.path.dirname(path), exist_ok=True)
        except OSError:
            pass

    def __call__(self, text):
        line = "%s  %s" % (time.strftime("%Y-%m-%d %H:%M:%S"), text)
        with self.lock:
            try:
                if os.path.exists(self.path) and os.path.getsize(self.path) > 2 * 1024 * 1024:
                    os.replace(self.path, self.path + ".1")
                with open(self.path, "a", encoding="utf-8") as f:
                    f.write(line + "\n")
            except OSError:
                pass
        return line


log_line = Log(LOG_PATH)


# ---------------------------------------------------------------------------
# Windows 密码加密（DPAPI，只有当前 Windows 用户能解开）
# ---------------------------------------------------------------------------
class _Blob(ctypes.Structure):
    _fields_ = [("cbData", ctypes.wintypes.DWORD),
                ("pbData", ctypes.POINTER(ctypes.c_char))]


def _dpapi(data, decrypt=False):
    if not data:
        return ""
    try:
        crypt32 = ctypes.windll.crypt32
        kernel32 = ctypes.windll.kernel32
    except (AttributeError, OSError):
        # 非 Windows 环境直接明文（仅用于我自己测试界面）
        return data if not decrypt else data

    blob_in = _Blob(len(data), ctypes.cast(ctypes.create_string_buffer(data),
                                          ctypes.POINTER(ctypes.c_char)))
    blob_out = _Blob()
    fn = crypt32.CryptUnprotectData if decrypt else crypt32.CryptProtectData
    args = ([ctypes.byref(blob_in), None, None, None, None, 0,
             ctypes.byref(blob_out)] if decrypt else
            [ctypes.byref(blob_in), None, None, None, None, 0,
             ctypes.byref(blob_out)])
    if not fn(*args):
        return ""
    try:
        return ctypes.string_at(blob_out.pbData, blob_out.cbData)
    finally:
        kernel32.LocalFree(blob_out.pbData)


def enc_password(plain):
    if not plain:
        return ""
    raw = plain.encode("utf-8")
    out = _dpapi(raw, decrypt=False)
    if isinstance(out, bytes) and out:
        return "dpapi:" + base64.b64encode(out).decode("ascii")
    return "plain:" + base64.b64encode(raw).decode("ascii")


def dec_password(stored):
    if not stored:
        return ""
    try:
        if stored.startswith("dpapi:"):
            blob = base64.b64decode(stored[6:])
            out = _dpapi(blob, decrypt=True)
            if isinstance(out, bytes) and out:
                return out.decode("utf-8", "replace")
            return ""
        if stored.startswith("plain:"):
            return base64.b64decode(stored[6:]).decode("utf-8", "replace")
    except Exception:
        return ""
    return ""


# ---------------------------------------------------------------------------
# 配置（多服务器版本）
#   cfg["servers"] : 服务器列表，每项一台服务器
#     { id, name, host, ssh_port, username, password(已加密), remote_port }
#   其余为全局设置（本机、选项、外观等）
# ---------------------------------------------------------------------------
def _default_server():
    return {
        "id": "",
        "name": "服务器 1",
        "host": "",
        "ssh_port": 22,
        "username": "root",
        "password": "",
        "remote_port": 13389,
    }


DEFAULT_CONFIG = {
    "servers": [_default_server()],
    "tunnel_offset": TUNNEL_OFFSET,
    "local_addr": "127.0.0.1",
    "local_port": 3389,
    "bind_addr": "",          # 留空=让服务器自己决定（127.0.0.1，配合中继）
    "auto_start": False,      # 开机自动运行
    "auto_connect": False,    # 启动后自动连接全部服务器
    "start_minimized": False,  # 启动时最小化到托盘区
    "keepalive": 30,
    "reconnect": True,
    "verify_hostkey": True,
}

# 旧版（单服务器）配置里出现过的扁平字段，用于自动迁移
_LEGACY_FIELDS = ["host", "ssh_port", "username", "password", "remote_port"]


def _migrate_legacy(data):
    """把 v2.1.3 及更早的扁平配置迁移成多服务器结构。"""
    if not isinstance(data, dict):
        return data
    # 已经是多服务器结构（有 servers 且为列表）则不迁移
    if isinstance(data.get("servers"), list) and data["servers"]:
        return data
    # 没有任何旧服务器字段，保持默认
    if not any(k in data for k in _LEGACY_FIELDS):
        return data
    srv = _default_server()
    srv["host"] = str(data.get("host", "")).strip()
    srv["ssh_port"] = int(data.get("ssh_port", 22) or 22)
    srv["username"] = str(data.get("username", "root") or "root").strip()
    srv["password"] = str(data.get("password", "") or "")
    srv["remote_port"] = int(data.get("remote_port", 13389) or 13389)
    if srv["host"]:
        srv["name"] = srv["host"]
    new = dict(DEFAULT_CONFIG)
    new["servers"] = [srv]
    # 把仅存在于旧版全局区的字段（选项等）也带过来
    for k in ("tunnel_offset", "local_addr", "local_port", "auto_start",
              "auto_connect", "start_minimized", "keepalive", "reconnect",
              "verify_hostkey"):
        if k in data:
            new[k] = data[k]
    return new


def load_config():
    cfg = dict(DEFAULT_CONFIG)
    try:
        if os.path.exists(CONFIG_PATH):
            with open(CONFIG_PATH, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                cfg = _migrate_legacy(data)
                # v2.3.0 协议升级：旧版默认隧道偏移 10000 自动迁移到 1000。
                # 只对"恰好是旧默认值 10000"迁移；用户若自定义过其它偏移则保留。
                try:
                    if int(cfg.get("tunnel_offset", 0)) == 10000:
                        cfg["tunnel_offset"] = TUNNEL_OFFSET
                except (TypeError, ValueError):
                    cfg["tunnel_offset"] = TUNNEL_OFFSET
                # 兜底：保证 servers 是列表且非空
                if not isinstance(cfg.get("servers"), list) or not cfg["servers"]:
                    cfg["servers"] = [_default_server()]
                # 给每个服务器补上缺失键
                for s in cfg["servers"]:
                    base = _default_server()
                    base.update(s)
                    s.clear()
                    s.update(base)
    except Exception as exc:
        log_line("读取配置失败：%s" % exc)
        cfg = dict(DEFAULT_CONFIG)
    return cfg


def save_config(cfg):
    os.makedirs(CONFIG_DIR, exist_ok=True)
    tmp = CONFIG_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(cfg, f, ensure_ascii=False, indent=2)
    os.replace(tmp, CONFIG_PATH)


import uuid


def _gen_sid():
    return uuid.uuid4().hex[:8]


def _ensure_server_ids(cfg):
    """保证每个服务器都有唯一 id（用于 Treeview iid 与多连接索引）。"""
    seen = set()
    for s in cfg.get("servers", []):
        sid = (s.get("id") or "").strip()
        if not sid or sid in seen:
            sid = _gen_sid()
        s["id"] = sid
        seen.add(sid)
    return cfg


def find_server(cfg, sid):
    for s in cfg.get("servers", []):
        if s.get("id") == sid:
            return s
    return None


# ---------------------------------------------------------------------------
# 开机自启（注册表 Run 项，兼容 Win10 / Win11）
# ---------------------------------------------------------------------------
def exe_path():
    if getattr(sys, "frozen", False):
        return os.path.abspath(sys.executable)
    return os.path.abspath(sys.argv[0])


def autostart_command():
    exe = exe_path()
    if exe.lower().endswith(".py"):
        pyw = os.path.join(os.path.dirname(sys.executable), "pythonw.exe")
        runner = pyw if os.path.exists(pyw) else sys.executable
        return '"%s" "%s" --minimized' % (runner, exe)
    return '"%s" --minimized' % exe


def set_autostart(enabled):
    try:
        import winreg
    except ImportError:
        return False, "当前系统不支持（仅 Windows）"
    try:
        key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY, 0,
                             winreg.KEY_SET_VALUE)
    except OSError:
        try:
            key = winreg.CreateKey(winreg.HKEY_CURRENT_USER, RUN_KEY)
        except OSError as exc:
            return False, str(exc)
    try:
        if enabled:
            winreg.SetValueEx(key, APP_NAME, 0, winreg.REG_SZ, autostart_command())
        else:
            try:
                winreg.DeleteValue(key, APP_NAME)
            except FileNotFoundError:
                pass
        return True, ""
    except OSError as exc:
        return False, str(exc)
    finally:
        winreg.CloseKey(key)


def is_autostart_on():
    try:
        import winreg
        key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY, 0, winreg.KEY_READ)
        try:
            val, _ = winreg.QueryValueEx(key, APP_NAME)
            return bool(val)
        finally:
            winreg.CloseKey(key)
    except Exception:
        return False


# ---------------------------------------------------------------------------
# TCP 转发（把服务器反向隧道口收到的连接，转给本机 3389）
# ---------------------------------------------------------------------------
def _pipe(src, dst):
    try:
        while True:
            data = src.recv(65536)
            if not data:
                try:
                    dst.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
                return
            dst.sendall(data)
    except (OSError, ValueError):
        return


class ForwardServer:
    """paramiko 的 request_port_forward 把每个连接交给这个 handler。"""

    def __init__(self, local_addr, local_port, on_event):
        self.local_addr = local_addr
        self.local_port = local_port
        self.on_event = on_event
        self.threads = []
        self.open_socks = set()
        self.lock = threading.Lock()

    def __call__(self, channel, origin, server):
        def handle():
            peer = "%s:%s" % (origin[0], origin[1]) if origin else "?"
            try:
                sock = socket.create_connection((self.local_addr, self.local_port),
                                                timeout=10)
            except OSError as exc:
                self.on_event("⚠ 隧道来流量但本机 %s:%s 连不上（%s）。"
                              "请确认这台电脑已开启远程桌面。"
                              % (self.local_addr, self.local_port, exc))
                try:
                    channel.close()
                except Exception:
                    pass
                return
            with self.lock:
                self.open_socks.add(sock)
            self.on_event("→ 有远程连接进来：%s" % peer)
            t = threading.Thread(target=_pipe, args=(sock, channel), daemon=True)
            t.start()
            _pipe(channel, sock)
            t.join(timeout=10)
            for s in (sock, channel):
                try:
                    s.close()
                except Exception:
                    pass
            with self.lock:
                self.open_socks.discard(sock)
            self.on_event("← 远程连接已断开：%s" % peer)

        threading.Thread(target=handle, daemon=True).start()

    def close_all(self):
        with self.lock:
            for s in list(self.open_socks):
                try:
                    s.close()
                except OSError:
                    pass
            self.open_socks.clear()


# ---------------------------------------------------------------------------
# SSH 隧道
# ---------------------------------------------------------------------------
class Tunnel:
    def __init__(self, cfg, on_event, on_state):
        self.cfg = cfg
        self.on_event = on_event        # (text) 追加日志
        self.on_state = on_state        # (state:str, text:str) 更新界面状态
        self.client = None
        self.forwarder = None
        self.stop_event = threading.Event()
        self.thread = None
        self.connected = False
        self.reconnect_delay = 5
        self._last_state = "offline"

    # -- 隧道端口推导（必须与服务器端 mstsc-relay v2 完全一致）---------
    # 固定是加法：隧道口 = 转发口 + TUNNEL_OFFSET（v2.3.0 起为 1000）
    # 必须可逆（服务器要用 隧道口-1000 反推出转发口），所以不能"溢出时相减"。
    @staticmethod
    def tunnel_port(remote_port, offset=TUNNEL_OFFSET):
        return int(remote_port) + int(offset)

    @staticmethod
    def valid_port(remote_port, offset=TUNNEL_OFFSET):
        """转发端口是否在可用范围内。返回 (ok, 提示文字)。"""
        try:
            p = int(remote_port)
        except (TypeError, ValueError):
            return False, "转发端口必须填数字。"
        if not (1 <= p <= 65535):
            return False, "转发端口必须是 1-65535 之间的数字。"
        if p < 1024:
            return False, "转发端口建议用 1024 以上（1024 以下需要服务器 root 权限，且可能冲突）。"
        if p + int(offset) > 65535:
            return False, ("转发端口最大只能填 %s（因为隧道口 = 端口 + %s，不能超过 65535）。"
                           % (65535 - int(offset), offset))
        return True, ""

    def start(self):
        self.stop_event.clear()
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def stop(self):
        self.stop_event.set()
        self._disconnect()

    def _disconnect(self):
        self.connected = False
        if self.forwarder:
            self.forwarder.close_all()
            self.forwarder = None
        if self.client:
            try:
                self.client.close()
            except Exception:
                pass
            self.client = None

    # -- 主循环：连接 / 失败重连 ---------------------------------------
    def _run(self):
        import paramiko
        attempt = 0
        while not self.stop_event.is_set():
            attempt += 1
            try:
                self.on_state("connecting", "正在连接服务器…")
                self.on_event("正在连接 %s:%s（第 %d 次尝试）"
                              % (self.cfg["host"], self.cfg["ssh_port"], attempt))
                self._connect_once(paramiko)
                attempt = 0
                self.reconnect_delay = 5
                self.on_state("online", "已连接，隧道工作中")
                self.on_event("✅ 连接成功，隧道已建立。外部端口 %s 已可用。"
                              % self.cfg["remote_port"])
                # 阻塞在这里直到连接断开
                self._wait_loop(paramiko)
                if self.stop_event.is_set():
                    break
                self.on_event("⚠ 与服务器的连接断开了。")
            except Exception as exc:
                msg = self._explain(exc)
                self.on_event("❌ " + msg)
                self.on_state("error", "连接失败")
                if not self.cfg.get("reconnect", True):
                    break
            finally:
                self._disconnect()

            if self.stop_event.is_set():
                break
            delay = self.reconnect_delay
            self.reconnect_delay = min(self.reconnect_delay * 2, 60)
            self.on_state("waiting", "%d 秒后自动重连" % delay)
            for _ in range(delay):
                if self.stop_event.wait(1.0):
                    break
        self.on_state("offline", "已停止")
        self.on_event("隧道已停止。")

    def _connect_once(self, paramiko):
        cfg = self.cfg
        if not cfg.get("host"):
            raise ValueError("请先填写服务器 IP 或域名")
        client = paramiko.SSHClient()
        # 主机密钥策略：首次连接自动信任并落盘到 known_hosts，之后 paramiko 会自动
        # 比对；若服务器密钥变化则拒绝连接（防中间人）。关闭校验时仍用 AutoAddPolicy，
        # 但不加载也不保存 known_hosts。
        self._known_hosts = None
        if cfg.get("verify_hostkey", True):
            known = os.path.join(CONFIG_DIR, "known_hosts")
            os.makedirs(CONFIG_DIR, exist_ok=True)
            client.load_system_host_keys()
            if os.path.exists(known):
                try:
                    client.load_host_keys(known)
                except Exception:
                    pass
            client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            self._known_hosts = known
        else:
            client.set_missing_host_key_policy(paramiko.AutoAddPolicy())

        pwd = dec_password(cfg.get("password", ""))
        client.connect(
            hostname=cfg["host"],
            port=int(cfg["ssh_port"]),
            username=cfg["username"],
            password=pwd or None,
            timeout=15,
            banner_timeout=20,
            auth_timeout=20,
            look_for_keys=False,
            allow_agent=False,
        )
        # AutoAddPolicy 在首次连接时把新密钥加入内存；必须显式落盘，否则
        # known_hosts 永远不存在、重启后又变成"首次连接"，verify_hostkey 形同虚设。
        if self._known_hosts:
            try:
                client.get_host_keys().save(self._known_hosts)
            except Exception as exc:
                self.on_event("警告：保存 known_hosts 失败：%s" % exc)

        self.client = client

        transport = client.get_transport()
        transport.set_keepalive(int(cfg.get("keepalive") or 30))

        rport = int(cfg["remote_port"])
        tport = self.tunnel_port(rport, int(cfg.get("tunnel_offset") or TUNNEL_OFFSET))
        bind_addr = (cfg.get("bind_addr") or "").strip()

        self.forwarder = ForwardServer(cfg.get("local_addr") or "127.0.0.1",
                                       int(cfg.get("local_port") or 3389),
                                       self.on_event)
        try:
            transport.request_port_forward(bind_addr, tport, self.forwarder)
        except Exception as exc:
            hint = ""
            low = str(exc).lower()
            if "administratively prohibited" in low or "open failed" in low:
                hint = ("服务器禁止了端口转发。请让服务器管理员在 /etc/ssh/sshd_config "
                        "里确认 AllowTcpForwarding 不是 no，然后重启 sshd。")
            elif "address already in use" in low:
                hint = ("服务器上 %s 端口已被占用，说明可能有另一个客户端在用同一个转发端口，"
                        "或者上一次的连接还没释放。换个转发端口试试。" % tport)
            raise RuntimeError("请求服务器开端口失败：%s %s" % (exc, hint))

        self.connected = True
        self.on_event("隧道：服务器 127.0.0.1:%s  ←→  本机 %s:%s"
                      % (tport, cfg.get("local_addr") or "127.0.0.1",
                         cfg.get("local_port") or 3389))

    def _wait_loop(self, paramiko):
        transport = self.client.get_transport() if self.client else None
        while not self.stop_event.is_set():
            if transport is None or not transport.is_active():
                return
            self.stop_event.wait(2.0)

    @staticmethod
    def _explain(exc):
        """把英文异常翻译成人话。"""
        name = type(exc).__name__
        s = str(exc)
        low = s.lower()
        if isinstance(exc, ValueError):
            return s
        if name == "NoValidConnectionsError" or "unable to connect" in low:
            return ("连不上服务器的 SSH 端口。请检查：服务器 IP 是否正确、"
                    "SSH 端口是不是 22、服务器是否开机、云服务器安全组有没有放行 SSH 端口。")
        if "authentication failed" in low or name == "AuthenticationException":
            return "服务器拒绝了账号或密码。请检查 SSH 账号、密码是否正确（root 是否允许密码登录）。"
        if "timed out" in low or name in ("TimeoutError", "socket.timeout"):
            return ("连接服务器超时。请检查：服务器 IP 对不对、SSH 端口对不对、"
                    "服务器防火墙/安全组是否放行了 SSH 端口。")
        if "refused" in low:
            return "服务器拒绝连接。可能是 SSH 端口填错了，或服务器没开 SSH 服务。"
        if "name or service not known" in low or "getaddrinfo" in low or "nodename" in low:
            return "服务器地址解析不了，请检查域名或 IP 是否输入正确。"
        if "no route to host" in low or "unreachable" in low:
            return "网络到不了服务器，请检查服务器是否在线、IP 是否正确。"
        if "administratively prohibited" in low:
            return ("服务器不允许端口转发。需在服务器 /etc/ssh/sshd_config 里把 "
                    "AllowTcpForwarding 设为 yes（或删掉该行），然后 sudo systemctl restart ssh。")
        return "%s: %s" % (name, s)


# ---------------------------------------------------------------------------
# 界面
# ---------------------------------------------------------------------------
import tkinter as tk
from tkinter import ttk, messagebox, filedialog

# 托盘模块：打包时以 mstsc_tray 名称一起收进单文件
TRAY = None
try:
    import mstsc_tray as TRAY          # 打包后
except ImportError:
    try:
        import importlib.util as _ilu
        _base = os.path.dirname(os.path.abspath(__file__))
        # 兼容两种文件名：交付源码目录用 源码-tray.py，build 目录用 mstsc_tray.py
        _p = os.path.join(_base, "mstsc_tray.py")
        if not os.path.exists(_p):
            _p = os.path.join(_base, "源码-tray.py")
        if os.path.exists(_p):
            _s = _ilu.spec_from_file_location("mstsc_tray", _p)
            TRAY = _ilu.module_from_spec(_s)
            _s.loader.exec_module(TRAY)
        else:
            TRAY = None
    except Exception:
        TRAY = None

# 服务器端管理模块：通过 SSH 通道在远端安装/更新 mstsc-relay
SERVER_ADMIN = None
try:
    import server_admin as SERVER_ADMIN            # 打包后
except ImportError:
    try:
        import importlib.util as _ilu
        _p = os.path.join(os.path.dirname(os.path.abspath(__file__)), "server_admin.py")
        if os.path.exists(_p):
            _s = _ilu.spec_from_file_location("server_admin", _p)
            SERVER_ADMIN = _ilu.module_from_spec(_s)
            _s.loader.exec_module(SERVER_ADMIN)
        else:
            SERVER_ADMIN = None
    except Exception:
        SERVER_ADMIN = None


class App:
    C_OK = "#22c55e"
    C_ERR = "#ef4444"
    C_WAIT = "#f59e0b"
    C_IDLE = "#94a3b8"

    def __init__(self, root, start_minimized=False):
        self.root = root
        self.cfg = _ensure_server_ids(load_config())
        self.tunnels = {}            # sid -> Tunnel 实例（每个服务器一个）
        self.selected_sid = None
        self.events = queue.Queue()
        # 命令行 --minimized/--tray 优先，否则读用户配置（原实现忽略了配置项，
        # 导致界面勾选「启动后收进托盘」对手动启动完全无效）。
        cli_minimized = bool(start_minimized)
        self.start_minimized = cli_minimized or bool(self.cfg.get("start_minimized"))
        self.tray = None
        self._really_quit = False
        self._last_state = "offline"
        # 防止 _select_sid <-> <<TreeviewSelect>> 事件回环（曾导致主界面卡死）
        self._selecting = False
        # 防止填充 UI 时 StringVar trace 用空值反向覆盖配置
        self._filling = False

        root.title("%s v%s" % (APP_TITLE, APP_VERSION))
        root.minsize(720, 640)
        # 界面请求约 780x740；屏幕不够高时自动收缩，把余量留给日志区
        sw = root.winfo_screenwidth()
        sh = root.winfo_screenheight()
        w = 780 if sw >= 900 else min(sw - 40, 780)
        h = min(762, max(620, sh - 80))
        self._center(w, h)
        try:
            root.iconbitmap(default="")
        except Exception:
            pass

        self._build_ui()
        self._load_to_ui()
        root.protocol("WM_DELETE_WINDOW", self.on_close)
        # 点最小化时收进托盘（而不是留在任务栏）
        root.bind("<Unmap>", self._on_unmap)

        self.pump()
        self._init_tray()

        # 自动连接只由 auto_connect 决定；--minimized 仅控制窗口隐藏，
        # 不再绕过用户关闭自动连接的意愿（原实现 or start_minimized 会强制连接）。
        if self.cfg.get("auto_connect"):
            root.after(800, self.connect_all)

        log_line("客户端启动 v%s" % APP_VERSION)

    # -- 系统托盘 ------------------------------------------------------
    def _init_tray(self):
        if TRAY is None or not getattr(TRAY, "available", lambda: False)():
            self.log("⚠ 当前系统不支持托盘，关闭窗口将直接退出。")
            return
        try:
            self.tray = TRAY.TrayIcon(
                "远程桌面隧道 —— 未连接",
                on_show=lambda: self.events.put(("tray", "show", "")),
                on_toggle=lambda: self.events.put(("tray", "toggle", "")),
                on_about=lambda: self.events.put(("tray", "about", "")),
                on_exit=lambda: self.events.put(("tray", "exit", "")),
            )
            if self.tray.start():
                self.log("系统托盘已就绪：点 ✕ 或最小化只会收进托盘继续运行，"
                         "彻底退出请右键托盘图标选「退出」，"
                         "紧急时按 Ctrl+Alt+Q 强制退出。", "ok")
            else:
                self.tray = None
                self.log("⚠ 托盘初始化失败，关闭窗口将直接退出。")
        except Exception as exc:
            self.tray = None
            log_line("托盘初始化异常：%s" % exc)
            self.log("⚠ 托盘不可用（%s），关闭窗口将直接退出。" % exc)

    def _on_unmap(self, event=None):
        """窗口被最小化时收进托盘。"""
        if event is not None and event.widget is not self.root:
            return
        try:
            if self.root.state() == "iconic" and self.tray:
                self.root.after(60, self.hide_to_tray)
        except Exception:
            pass

    def hide_to_tray(self, silent=False):
        if not self.tray:
            # 没有托盘就老老实实最小化，别把窗口弄丢
            try:
                self.root.iconify()
            except Exception:
                pass
            return
        try:
            self.root.withdraw()
        except Exception:
            return
        if not silent:
            try:
                self.root.after(0, lambda: None)
            except Exception:
                pass

    def show_window(self):
        try:
            self.root.deiconify()
            self.root.state("normal")
            self.root.lift()
            self.root.focus_force()
            # 强制置顶一下再取消，确保从托盘点出来能真的到最前
            self.root.attributes("-topmost", True)
            self.root.after(200, lambda: self.root.attributes("-topmost", False))
        except Exception:
            pass

    def _tray_action(self, action):
        if action == "show":
            self.show_window()
        elif action == "toggle":
            if any(t and t.connected for t in self.tunnels.values()):
                self.disconnect_all()
            else:
                self.show_window()
                self.connect_all()
        elif action == "about":
            self.show_window()
            messagebox.showinfo(
                "关于",
                "%s v%s\n\n"
                "把本机远程桌面(3389)通过 SSH 反向隧道送到公网服务器，\n"
                "其他人用「服务器IP:转发端口」即可用 mstsc 连进来。\n\n"
                "托盘图标：左键=显示窗口，右键=菜单\n"
                "配置文件：%s" % (APP_TITLE, APP_VERSION, CONFIG_PATH))
        elif action == "exit":
            self.request_quit(force_ask=True)

    def request_quit(self, force_ask=False):
        """真正退出（托盘菜单或确认后调用）。"""
        active = [sid for sid, t in self.tunnels.items() if t and t.connected]
        if active:
            if force_ask and not messagebox.askyesno(
                    "退出确认",
                    "还有 %d 台服务器的隧道连着，退出后别人就连不进来了。\n确定要退出吗？"
                    % len(active)):
                return
        self._really_quit = True
        try:
            self.save(notify=False)
        except Exception:
            pass
        for sid in list(self.tunnels.keys()):
            self._teardown_tunnel(sid)
        if self.tray:
            try:
                self.tray.destroy()
            except Exception:
                pass
            self.tray = None
        try:
            self.root.destroy()
        except Exception:
            pass

    # -- 布局 ----------------------------------------------------------
    def _center(self, w, h):
        sw = self.root.winfo_screenwidth()
        sh = self.root.winfo_screenheight()
        x = max(0, (sw - w) // 2)
        y = max(0, (sh - h) // 3)
        self.root.geometry("%dx%d+%d+%d" % (w, h, x, y))

    def _build_ui(self):
        style = ttk.Style()
        try:
            style.theme_use("vista")
        except tk.TclError:
            try:
                style.theme_use("clam")
            except tk.TclError:
                pass
        style.configure("TLabel", padding=(0, 2))
        style.configure("Hint.TLabel", foreground="#64748b")

        outer = ttk.Frame(self.root, padding=14)
        outer.pack(fill="both", expand=True)

        # 状态条
        bar = ttk.Frame(outer)
        bar.pack(fill="x", pady=(0, 10))
        self.dot = tk.Canvas(bar, width=14, height=14, highlightthickness=0,
                             bg=self.root.cget("bg") if self.root.cget("bg") else None)
        self.dot.pack(side="left", padx=(0, 8))
        self._dot_id = self.dot.create_oval(2, 2, 12, 12, fill=self.C_IDLE, outline="")
        self.lbl_state = ttk.Label(bar, text="未连接", font=("Microsoft YaHei UI", 11, "bold"))
        self.lbl_state.pack(side="left")
        self.lbl_detail = ttk.Label(bar, text="", style="Hint.TLabel")
        self.lbl_detail.pack(side="left", padx=(10, 0))

        # 服务器列表（可同时连接多台，各自转发到本机同一个远程桌面）
        box1 = ttk.LabelFrame(outer, text=" 服务器列表（可同时连接多台，统一转发到本机远程桌面） ", padding=10)
        box1.pack(fill="x")

        # 工具栏
        tb = ttk.Frame(box1)
        tb.pack(fill="x", pady=(0, 8))
        self.btn_srv_new = ttk.Button(tb, text="＋ 新增服务器", width=13,
                                      command=self.server_add)
        self.btn_srv_new.pack(side="left")
        self.btn_srv_del = ttk.Button(tb, text="－ 删除选中", width=11,
                                      command=self.server_delete, state="disabled")
        self.btn_srv_del.pack(side="left", padx=(6, 0))
        self.btn_srv_conn = ttk.Button(tb, text="连接选中", width=10,
                                      command=self.connect_selected, state="disabled")
        self.btn_srv_conn.pack(side="left", padx=(6, 0))
        self.btn_srv_disc = ttk.Button(tb, text="断开选中", width=10,
                                      command=self.disconnect_selected, state="disabled")
        self.btn_srv_disc.pack(side="left", padx=(6, 0))
        ttk.Label(tb, text="  ").pack(side="left")
        self.btn_srv_connall = ttk.Button(tb, text="连接全部", width=10,
                                         command=self.connect_all)
        self.btn_srv_connall.pack(side="left", padx=(6, 0))
        self.btn_srv_discall = ttk.Button(tb, text="断开全部", width=10,
                                         command=self.disconnect_all)
        self.btn_srv_discall.pack(side="left", padx=(6, 0))

        # 列表 + 详情 左右分栏
        paned = ttk.PanedWindow(box1, orient="horizontal")
        paned.pack(fill="x", pady=(0, 6))

        # 左：Treeview 列表
        left = ttk.Frame(paned)
        cols = ("status", "name", "host", "ssh", "remote")
        self.tree = ttk.Treeview(left, columns=cols, show="headings", height=5,
                                 selectmode="browse")
        self.tree.heading("status", text="状态")
        self.tree.column("status", width=46, anchor="center")
        self.tree.heading("name", text="名称")
        self.tree.column("name", width=96, anchor="w")
        self.tree.heading("host", text="服务器地址")
        self.tree.column("host", width=160, anchor="w")
        self.tree.heading("ssh", text="SSH端口")
        self.tree.column("ssh", width=58, anchor="center")
        self.tree.heading("remote", text="转发端口")
        self.tree.column("remote", width=64, anchor="center")
        self.tree.tag_configure("online", foreground="#16a34a")
        self.tree.tag_configure("offline", foreground="#64748b")
        self.tree.tag_configure("busy", foreground="#d97706")
        self.tree.tag_configure("error", foreground="#dc2626")
        self.tree.bind("<<TreeviewSelect>>", self._on_tree_select)
        sb_l = ttk.Scrollbar(left, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=sb_l.set)
        self.tree.pack(side="left", fill="both", expand=True)
        sb_l.pack(side="right", fill="y")
        paned.add(left, weight=3)

        # 右：选中服务器的编辑详情
        right = ttk.Frame(paned)
        right.columnconfigure(1, weight=1)
        self.sf_name = tk.StringVar()
        self.sf_host = tk.StringVar()
        self.sf_ssh = tk.StringVar()
        self.sf_user = tk.StringVar()
        self.sf_pass = tk.StringVar()
        self.sf_remote = tk.StringVar()
        self._sf_vars = [self.sf_name, self.sf_host, self.sf_ssh,
                         self.sf_user, self.sf_pass, self.sf_remote]
        for v in self._sf_vars:
            v.trace_add("write", self._on_sf_edit)
        ttk.Label(right, text="名称").grid(row=0, column=0, sticky="w", pady=3)
        ttk.Entry(right, textvariable=self.sf_name).grid(row=0, column=1, sticky="we",
                                                         padx=(6, 0), pady=3)
        ttk.Label(right, text="服务器 IP / 域名").grid(row=1, column=0, sticky="w", pady=3)
        ttk.Entry(right, textvariable=self.sf_host).grid(row=1, column=1, sticky="we",
                                                        padx=(6, 0), pady=3)
        ttk.Label(right, text="SSH 端口").grid(row=2, column=0, sticky="w", pady=3)
        ttk.Spinbox(right, from_=1, to=65535, textvariable=self.sf_ssh, width=10).grid(
            row=2, column=1, sticky="w", padx=(6, 0), pady=3)
        ttk.Label(right, text="SSH 账号").grid(row=3, column=0, sticky="w", pady=3)
        ttk.Entry(right, textvariable=self.sf_user).grid(row=3, column=1, sticky="we",
                                                        padx=(6, 0), pady=3)
        ttk.Label(right, text="SSH 密码").grid(row=4, column=0, sticky="w", pady=3)
        self.sf_ent_pass = ttk.Entry(right, textvariable=self.sf_pass, show="●")
        self.sf_ent_pass.grid(row=4, column=1, sticky="we", padx=(6, 0), pady=3)
        self.sf_showpwd = tk.BooleanVar(value=False)
        ttk.Checkbutton(right, text="显示密码", variable=self.sf_showpwd,
                        command=self._toggle_sf_pwd).grid(row=5, column=1, sticky="w",
                                                         padx=(6, 0), pady=2)
        ttk.Label(right, text="转发端口").grid(row=6, column=0, sticky="w", pady=3)
        ttk.Spinbox(right, from_=1024, to=65535 - TUNNEL_OFFSET, increment=1,
                    textvariable=self.sf_remote, width=10).grid(
            row=6, column=1, sticky="w", padx=(6, 0), pady=3)
        self.lbl_sf_hint = ttk.Label(right, text="", style="Hint.TLabel", wraplength=300)
        self.lbl_sf_hint.grid(row=7, column=0, columnspan=2, sticky="w", pady=(6, 0))
        paned.add(right, weight=2)

        ttk.Label(box1, text="每台服务器填各自的 IP、SSH 端口、以及「对外转发端口」（互不相同即可）；"
                             "所有服务器都转发到本机同一个远程桌面（默认 127.0.0.1:3389）。\n"
                             "别人用「服务器IP:转发端口」即可从对应这台服务器连进来。",
                  style="Hint.TLabel", wraplength=760).pack(anchor="w", pady=(2, 0))

        # 本机设置
        box2 = ttk.LabelFrame(outer, text=" 本机设置 ", padding=12)
        box2.pack(fill="x", pady=(10, 0))
        box2.columnconfigure(1, weight=1)
        box2.columnconfigure(3, weight=1)

        self.var_laddr = tk.StringVar()
        self.var_lport = tk.StringVar()
        ttk.Label(box2, text="本机地址").grid(row=0, column=0, sticky="w", pady=4)
        ttk.Entry(box2, textvariable=self.var_laddr).grid(row=0, column=1, sticky="we",
                                                          padx=(8, 0), pady=4)
        ttk.Label(box2, text="本机端口").grid(row=0, column=2, sticky="e", pady=4)
        ttk.Spinbox(box2, from_=1, to=65535, textvariable=self.var_lport, width=10).grid(
            row=0, column=3, sticky="w", padx=(8, 0), pady=4)
        ttk.Label(box2, text="默认 127.0.0.1:3389 就是本机远程桌面，一般不用改。",
                  style="Hint.TLabel").grid(row=1, column=0, columnspan=4, sticky="w")

        # 选项
        box3 = ttk.LabelFrame(outer, text=" 选项 ", padding=12)
        box3.pack(fill="x", pady=(10, 0))
        self.var_auto = tk.BooleanVar()
        self.var_autoconn = tk.BooleanVar()
        self.var_reconn = tk.BooleanVar()
        self.var_minimized = tk.BooleanVar()

        ttk.Checkbutton(box3, text="开机自动运行（登录 Windows 后自动启动本程序）",
                        variable=self.var_auto,
                        command=self._on_auto_toggle).grid(row=0, column=0, sticky="w", pady=2)
        ttk.Checkbutton(box3, text="启动后自动连接",
                        variable=self.var_autoconn).grid(row=0, column=1, sticky="w",
                                                         padx=(24, 0), pady=2)
        ttk.Checkbutton(box3, text="断线自动重连",
                        variable=self.var_reconn).grid(row=1, column=0, sticky="w", pady=2)
        ttk.Checkbutton(box3, text="启动后直接收进系统托盘（不弹窗）",
                        variable=self.var_minimized).grid(row=1, column=1, sticky="w",
                                                          padx=(24, 0), pady=2)

        # 服务器端管理（通过已建立的 SSH 通道在远端安装/更新 mstsc-relay）
        box5 = ttk.LabelFrame(outer, text=" 服务器端管理（经 SSH 通道） ", padding=12)
        box5.pack(fill="x", pady=(10, 0))
        self.lbl_srv_state = ttk.Label(box5, text="未检测", style="Hint.TLabel")
        self.lbl_srv_state.pack(anchor="w", pady=(0, 6))
        sbtns = ttk.Frame(box5)
        sbtns.pack(fill="x")
        self.btn_srv_install = ttk.Button(sbtns, text="安装/更新服务器", width=16,
                                          command=self.server_install, state="disabled")
        self.btn_srv_install.pack(side="left")
        self.btn_srv_updatecn = ttk.Button(sbtns, text="刷新CN段", width=12,
                                           command=self.server_update_cn, state="disabled")
        self.btn_srv_updatecn.pack(side="left", padx=(8, 0))
        self.btn_srv_status = ttk.Button(sbtns, text="查看状态", width=11,
                                         command=self.server_status, state="disabled")
        self.btn_srv_status.pack(side="left", padx=(8, 0))
        self.btn_srv_uninstall = ttk.Button(sbtns, text="卸载服务器", width=12,
                                            command=self.server_uninstall, state="disabled")
        self.btn_srv_uninstall.pack(side="left", padx=(8, 0))
        ttk.Label(box5, text="需先「连接」成功，且服务器 SSH 账号有 sudo 权限（root 登录免 sudo）。"
                  "操作前会弹窗确认，避免误操作。", style="Hint.TLabel", wraplength=680).pack(
            anchor="w", pady=(6, 0))

        # 按钮
        btns = ttk.Frame(outer)
        btns.pack(fill="x", pady=(12, 0))
        ttk.Button(btns, text="保存设置", command=self.save,
                   width=12).pack(side="left")
        ttk.Button(btns, text="打开日志", command=self.open_log,
                   width=11).pack(side="right")
        ttk.Button(btns, text="清空日志", command=self.clear_log,
                   width=10).pack(side="right", padx=(0, 8))

        # 日志
        box4 = ttk.LabelFrame(outer, text=" 运行日志 ", padding=8)
        box4.pack(fill="both", expand=True, pady=(10, 0))
        self.txt = tk.Text(box4, height=6, wrap="word", font=("Consolas", 9),
                           bg="#0f172a", fg="#e2e8f0", insertbackground="#e2e8f0",
                           relief="flat", padx=8, pady=6)
        sb = ttk.Scrollbar(box4, orient="vertical", command=self.txt.yview)
        self.txt.configure(yscrollcommand=sb.set)
        self.txt.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")
        self.txt.configure(state="disabled")
        for tag, color in (("ok", "#4ade80"), ("err", "#f87171"),
                           ("warn", "#fbbf24"), ("info", "#93c5fd")):
            self.txt.tag_configure(tag, foreground=color)

        # 底部提示
        self.lbl_foot = ttk.Label(outer, text="", style="Hint.TLabel",
                                  wraplength=700, justify="left")
        self.lbl_foot.pack(fill="x", pady=(8, 0))

        self.lbl_tray_hint = ttk.Label(
            outer, text="✕ 或最小化 = 收进右下角托盘继续运行（隧道不断）　·　"
                        "彻底退出请右键托盘图标选「退出」",
            style="Hint.TLabel", wraplength=700, justify="left")
        self.lbl_tray_hint.pack(fill="x")

    def _toggle_sf_pwd(self):
        self.sf_ent_pass.configure(show="" if self.sf_showpwd.get() else "●")

    # -- 配置 <-> 界面 -------------------------------------------------
    def _load_to_ui(self):
        c = self.cfg
        # 服务器列表
        self._rebuild_tree()
        # 本机 / 全局
        self.var_laddr.set(c.get("local_addr", "127.0.0.1"))
        self.var_lport.set(str(c.get("local_port", 3389)))
        auto_now = is_autostart_on()
        self.var_auto.set(auto_now)
        self.cfg["auto_start"] = auto_now
        self.var_autoconn.set(bool(c.get("auto_connect")))
        self.var_reconn.set(bool(c.get("reconnect", True)))
        self.var_minimized.set(bool(c.get("start_minimized")))
        if self.cfg["servers"]:
            self._select_sid(self.cfg["servers"][0]["id"])
        self._update_foot()

    def _collect(self):
        def as_int(var, default):
            try:
                return int(str(var.get()).strip())
            except (TypeError, ValueError):
                return default
        c = self.cfg
        # 先把右侧详情当前的内容写回选中的服务器（防止漏存）
        self._flush_sf_to_selected()
        # 本机 / 全局
        c["local_addr"] = self.var_laddr.get().strip() or "127.0.0.1"
        c["local_port"] = as_int(self.var_lport, 3389)
        c["auto_start"] = bool(self.var_auto.get())
        c["auto_connect"] = bool(self.var_autoconn.get())
        c["reconnect"] = bool(self.var_reconn.get())
        c["start_minimized"] = bool(self.var_minimized.get())
        c["tunnel_offset"] = TUNNEL_OFFSET
        # 清理 tunnels 字典里已不存在的服务器
        live = {s["id"] for s in c["servers"]}
        for sid in list(self.tunnels.keys()):
            if sid not in live:
                self._teardown_tunnel(sid)
        return c

    # -- 服务器列表（Treeview）---------------------------------------
    def _rebuild_tree(self):
        for row in self.tree.get_children():
            self.tree.delete(row)
        for s in self.cfg["servers"]:
            self.tree.insert("", "end", iid=s["id"],
                            values=("○", s.get("name", ""), s.get("host", ""),
                                    s.get("ssh_port", 22), s.get("remote_port", 13389)))
        # 状态着色：没有 tunnel 的标 offline，有则按实际状态
        for s in self.cfg["servers"]:
            t = self.tunnels.get(s["id"])
            if t and t.connected:
                self.tree.item(s["id"], tags=("online",))
                self.tree.set(s["id"], "status", "●")
            else:
                self.tree.item(s["id"], tags=("offline",))
                self.tree.set(s["id"], "status", "○")

    def _select_sid(self, sid):
        # 关键：程序主动设置选中项会触发 <<TreeviewSelect>>，
        # 若不拦截，_on_tree_select 会再次调用本方法形成无限回环，
        # 把主线程事件队列淹没 → 窗口无响应、无法退出。
        self._selecting = True
        try:
            self.selected_sid = sid
            if sid:
                self.tree.selection_set(sid)
            else:
                self.tree.selection_remove(self.tree.selection())
        finally:
            self._selecting = False
        self._fill_sf(sid)
        self._update_sf_btn_state()

    def _fill_sf(self, sid):
        # 关键：填充 UI 时 StringVar.set 会触发 _on_sf_edit 的 write trace。
        # 若不拦截，会用「尚未填好/为空」的 UI 值反向覆盖 cfg，导致每次
        # 启动都把服务器 IP/端口/密码清空。用 _filling 标志屏蔽这段回写。
        self._filling = True
        try:
            s = find_server(self.cfg, sid)
            if not s:
                for v in self._sf_vars:
                    v.set("")
                return
            self.sf_name.set(s.get("name", ""))
            self.sf_host.set(s.get("host", ""))
            self.sf_ssh.set(str(s.get("ssh_port", 22)))
            self.sf_user.set(s.get("username", "root"))
            self.sf_pass.set(dec_password(s.get("password", "")))
            self.sf_remote.set(str(s.get("remote_port", 13389)))
        finally:
            self._filling = False
        self._update_sf_hint()

    def _on_sf_edit(self, *_a):
        # 程序正在往 UI 填充数据时不要回写（否则会用空值覆盖配置）
        if getattr(self, "_filling", False):
            return
        s = find_server(self.cfg, self.selected_sid)
        if not s:
            return
        try:
            ssh = int(self.sf_ssh.get())
        except (TypeError, ValueError):
            ssh = 22
        try:
            remote = int(self.sf_remote.get())
        except (TypeError, ValueError):
            remote = 13389
        s["name"] = self.sf_name.get().strip() or s.get("host", "") or "服务器"
        s["host"] = self.sf_host.get().strip()
        s["ssh_port"] = ssh
        s["username"] = self.sf_user.get().strip() or "root"
        s["password"] = enc_password(self.sf_pass.get())
        s["remote_port"] = remote
        # 同步列表该行
        if self.tree.exists(s["id"]):
            self.tree.set(s["id"], "name", s["name"])
            self.tree.set(s["id"], "host", s["host"])
            self.tree.set(s["id"], "ssh", ssh)
            self.tree.set(s["id"], "remote", remote)
        self._update_sf_hint()

    def _flush_sf_to_selected(self):
        # _on_sf_edit 已经实时回写，这里只是兜底
        self._on_sf_edit()

    def _update_sf_hint(self):
        try:
            remote = int(self.sf_remote.get())
        except (TypeError, ValueError):
            remote = 0
        ok, msg = Tunnel.valid_port(remote, TUNNEL_OFFSET)
        if ok:
            tp = Tunnel.tunnel_port(remote)
            self.lbl_sf_hint.configure(
                text="对外转发端口 %s → 服务器隧道口 %s\n别人用 服务器IP:%s 连进来（连到本机 %s:%s）"
                      % (remote, tp, remote, self.var_laddr.get().strip() or "127.0.0.1",
                         self.var_lport.get() or 3389))
        else:
            self.lbl_sf_hint.configure(text="⚠ %s" % msg)

    def _on_tree_select(self, *_a):
        # 用户点击列表项时切换服务器。
        # 注意：程序主动 selection_set 也会异步触发本回调，此时 selection
        # 与 selected_sid 已一致，直接返回，避免与 _select_sid 无限回环
        # （该回环曾把主线程事件队列淹没，导致窗口打不开且退不出）。
        if getattr(self, "_selecting", False):
            return
        sel = self.tree.selection()
        if not sel:
            self.selected_sid = None
            self._update_sf_btn_state()
            return
        sid = sel[0]
        if sid == self.selected_sid:
            return
        self._select_sid(sid)

    def _update_sf_btn_state(self):
        has = bool(self.selected_sid)
        self.btn_srv_del.configure(state="normal" if has else "disabled")
        self.btn_srv_conn.configure(state="normal" if has else "disabled")
        self.btn_srv_disc.configure(state="normal" if has else "disabled")
        for b in (self.btn_srv_install, self.btn_srv_updatecn,
                  self.btn_srv_status, self.btn_srv_uninstall):
            b.configure(state="normal" if (has and self._is_connected(self.selected_sid)) else "disabled")

    def save(self, notify=True):
        cfg = self._collect()
        try:
            save_config(cfg)
        except Exception as exc:
            messagebox.showerror("保存失败", "配置文件写入失败：\n%s" % exc)
            return False
        ok, err = set_autostart(cfg["auto_start"])
        if not ok and cfg["auto_start"]:
            messagebox.showwarning("开机自启设置失败",
                                   "写入注册表失败：%s\n（不影响手动运行）" % err)
        self._update_foot()
        if notify:
            self.log("设置已保存。" + (
                "（已设置开机自动运行）" if cfg["auto_start"] else ""), "ok")
        return True

    def _on_auto_toggle(self):
        want = bool(self.var_auto.get())
        ok, err = set_autostart(want)
        if not ok:
            messagebox.showwarning("设置失败", "开机自启设置失败：\n%s" % err)
            self.var_auto.set(not want)
            return
        self.cfg["auto_start"] = want
        self.log("已%s开机自动运行。" % ("开启" if want else "关闭"), "ok")
        self._update_foot()

    def _update_foot(self):
        auto = "开机自动运行：已开启" if self.var_auto.get() else "开机自动运行：未开启"
        n_total = len(self.cfg["servers"])
        n_on = sum(1 for t in self.tunnels.values() if t and t.connected)
        txt = ("%s　·　共 %d 台服务器，已连接 %d 台　·　"
               "所有服务器统一转发到本机 %s:%s"
               % (auto, n_total, n_on,
                  self.var_laddr.get().strip() or "127.0.0.1",
                  self.var_lport.get() or 3389))
        self.lbl_foot.configure(text=txt)

    # -- 日志 ----------------------------------------------------------
    def log(self, text, kind="info"):
        self.events.put(("log", text, kind))

    def _append(self, text, kind="info"):
        line = log_line(text)
        tag = {"ok": "ok", "err": "err", "warn": "warn"}.get(kind, "info")
        low = text.lower()
        if "❌" in text or "失败" in text:
            tag = "err"
        elif "⚠" in text:
            tag = "warn"
        elif "✅" in text:
            tag = "ok"
        self.txt.configure(state="normal")
        self.txt.insert("end", line + "\n", tag)
        self.txt.see("end")
        self.txt.configure(state="disabled")

    def clear_log(self):
        self.txt.configure(state="normal")
        self.txt.delete("1.0", "end")
        self.txt.configure(state="disabled")

    def open_log(self):
        try:
            os.startfile(LOG_PATH)  # noqa
        except Exception:
            messagebox.showinfo("日志位置", LOG_PATH)

    # -- 状态（多服务器）-----------------------------------------------
    def _is_connected(self, sid):
        t = self.tunnels.get(sid)
        return bool(t and t.connected)

    def _summary(self):
        """根据所有 tunnel 算出汇总状态，刷新顶部状态条。"""
        n_total = len(self.cfg["servers"])
        states = [t._last_state if (t and hasattr(t, "_last_state")) else "offline"
                  for t in self.tunnels.values()]
        n_on = sum(1 for t in self.tunnels.values() if t and t.connected)
        if n_on == 0:
            self.dot.itemconfigure(self._dot_id, fill=self.C_IDLE)
            self.lbl_state.configure(text="未连接")
            self.lbl_detail.configure(text="没有活跃的隧道")
        elif n_on == n_total and n_total:
            self.dot.itemconfigure(self._dot_id, fill=self.C_OK)
            self.lbl_state.configure(text="全部已连接")
            self.lbl_detail.configure(text="%d 台服务器隧道工作中" % n_on)
        else:
            busy = any(s in ("connecting", "waiting") for s in states)
            self.dot.itemconfigure(self._dot_id,
                                   fill=self.C_WAIT if busy else self.C_OK)
            self.lbl_state.configure(text="部分已连接")
            self.lbl_detail.configure(text="已连接 %d / %d 台" % (n_on, n_total))
        # 托盘提示 + 右键菜单「连接/断开隧道」文案状态同步
        if self.tray:
            try:
                self.tray.set_tooltip("远程桌面隧道 —— %s（%d/%d 台已连接）"
                                      % (self.lbl_state.cget("text"), n_on, n_total))
                if hasattr(self.tray, "set_state_online"):
                    self.tray.set_state_online(n_on > 0)
            except Exception:
                pass

    def _set_state(self, sid, state, text):
        """单台服务器的状态更新：刷新 Treeview 行 + 顶部汇总。"""
        t = self.tunnels.get(sid)
        if t is not None:
            t._last_state = state
        # Treeview 行
        if self.tree.exists(sid):
            tag = {"online": "online", "connecting": "busy", "waiting": "busy",
                   "error": "error", "offline": "offline"}.get(state, "offline")
            self.tree.item(sid, tags=(tag,))
            self.tree.set(sid, "status", {"online": "●", "connecting": "◌",
                                          "waiting": "◌", "error": "✕",
                                          "offline": "○"}.get(state, "○"))
        # 若是选中服务器，把详情区状态也回显一点
        if sid == self.selected_sid and state in ("connecting", "waiting", "error"):
            self.lbl_sf_hint.configure(
                text=text or {"connecting": "正在连接…", "waiting": "等待重连",
                              "error": "连接失败"}.get(state, ""))
        # 服务器端管理按钮：仅当选中且已连接时可用
        self._update_sf_btn_state()
        # 汇总
        self._summary()

    def _srv_set_state(self, state, text):
        """服务器端管理操作的进行中状态提示。"""
        if state == "idle":
            self.lbl_srv_state.configure(text="就绪")
        else:
            self.lbl_srv_state.configure(text="⏳ %s" % (text or "正在操作…"))

    def pump(self):
        """UI 事件泵：把后台线程塞进队列的事件转到主线程处理。

        关键：每个事件单独 try/except，且 after 链放在 finally 里保证
        「永远续上」。以前只有外层 try 捕获 queue.Empty，任意一个事件
        处理抛异常就会跳过 after，泵永久停摆——托盘的「显示窗口/退出」
        全靠这个泵分发，泵一死就表现为「窗口打不开且退不出」。
        """
        try:
            while True:
                try:
                    item = self.events.get_nowait()
                except queue.Empty:
                    break
                try:
                    self._dispatch(item)
                except Exception as exc:
                    # 单个事件出错不能拖垮整个泵，写日志后继续
                    try:
                        log_line("事件处理异常(%s)：%s" % (
                            item[0] if item else "?", exc))
                    except Exception:
                        pass
        except Exception as exc:
            # 极端情况的整体兜底
            try:
                log_line("事件泵异常：%s" % exc)
            except Exception:
                pass
        finally:
            # 只要窗口还在，就必须续上 after，否则 UI 与托盘彻底失灵
            try:
                if self.root.winfo_exists():
                    self.root.after(200, self.pump)
            except Exception:
                pass

    def _dispatch(self, item):
        """分发单个事件（从 pump 拆出，便于逐条异常隔离）。"""
        if item[0] == "log":
            self._append(item[1], item[2])
            if "有远程连接进来" in item[1]:
                n_on = sum(1 for t in self.tunnels.values() if t and t.connected)
                self.lbl_detail.configure(
                    text="有远程连接进来！当前 %d 台服务器隧道活跃" % n_on)
        elif item[0] == "state":
            self._set_state(item[1], item[2], item[3])
            # 连接上线后，顺带查询这台服务器的安装状态
            if item[2] == "online":
                self._refresh_server_installed(item[1])
        elif item[0] == "srvlog":
            self._append(item[1], item[2])
        elif item[0] == "srvstate":
            self._srv_set_state(item[1], item[2])
        elif item[0] == "srvinstalled":
            self._on_srv_installed(item[1], item[2])
        elif item[0] == "tray":
            self._tray_action(item[1])

    # -- 连接控制（多服务器）-------------------------------------------
    def _check_local_rdp(self):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(1.5)
        try:
            return s.connect_ex((self.var_laddr.get() or "127.0.0.1",
                                 int(self.var_lport.get() or 3389))) == 0
        except Exception:
            return False
        finally:
            try:
                s.close()
            except OSError:
                pass

    def _connect_server(self, sid, silent=False):
        """连接单台服务器（不弹全局警告，错误走日志）。"""
        s = find_server(self.cfg, sid)
        if not s:
            return
        # 若该 sid 已有存活线程（connected/connecting/error/waiting 都可能仍活着），
        # 先彻底停止再重建，避免旧线程泄漏、双线程争抢同一端口、状态事件抖动。
        old = self.tunnels.get(sid)
        if old is not None:
            old.stop()
            self.tunnels.pop(sid, None)
        # 预检查
        if not s.get("host"):
            if not silent:
                messagebox.showwarning("缺少信息",
                                       "「%s」没有填写服务器 IP / 域名。" % s.get("name", sid))
            return
        if not dec_password(s.get("password", "")):
            if not silent:
                messagebox.showwarning("缺少信息",
                                       "「%s」没有填写 SSH 密码。" % s.get("name", sid))
            return
        ok, msg = Tunnel.valid_port(s.get("remote_port", 13389),
                                   int(self.cfg.get("tunnel_offset") or TUNNEL_OFFSET))
        if not ok:
            self.log("⚠ 「%s」%s" % (s.get("name", sid), msg), "warn")
            return
        cfg = {
            "host": s["host"], "ssh_port": int(s.get("ssh_port", 22)),
            "username": s.get("username", "root"),
            "password": s.get("password", ""),
            "remote_port": int(s.get("remote_port", 13389)),
            "local_addr": self.cfg.get("local_addr", "127.0.0.1"),
            "local_port": int(self.cfg.get("local_port", 3389)),
            "tunnel_offset": int(self.cfg.get("tunnel_offset") or TUNNEL_OFFSET),
            "keepalive": int(self.cfg.get("keepalive", 30)),
            "reconnect": bool(self.cfg.get("reconnect", True)),
            "verify_hostkey": bool(self.cfg.get("verify_hostkey", True)),
        }
        t = Tunnel(cfg, self.log,
                   lambda st, tx, _sid=sid: self.events.put(("state", _sid, st, tx)))
        self.tunnels[sid] = t
        t.start()

    def connect_selected(self):
        if not self.selected_sid:
            messagebox.showwarning("未选择", "请先在左侧列表选中一台服务器。")
            return
        if not self.save(notify=False):
            return
        if not self._check_local_rdp():
            if not messagebox.askyesno(
                    "本机远程桌面好像没开",
                    "检测到本机 3389 端口没有监听，可能没有开启「远程桌面」。\n\n"
                    "要继续连接吗？（连上也能建隧道，但别人连进来会失败）"):
                return
        self._connect_server(self.selected_sid)

    def connect_all(self):
        if not self.save(notify=False):
            return
        if not self.cfg["servers"]:
            messagebox.showwarning("没有服务器", "请先新增一台服务器。")
            return
        if not self._check_local_rdp():
            if not messagebox.askyesno(
                    "本机远程桌面好像没开",
                    "检测到本机 3389 端口没有监听，可能没有开启「远程桌面」。\n\n"
                    "要继续连接吗？（连上也能建隧道，但别人连进来会失败）"):
                return
        for s in self.cfg["servers"]:
            self._connect_server(s["id"], silent=True)

    def _teardown_tunnel(self, sid):
        t = self.tunnels.pop(sid, None)
        if t:
            try:
                t.stop()
            except Exception:
                pass
        if self.tree.exists(sid):
            self.tree.item(sid, tags=("offline",))
            self.tree.set(sid, "status", "○")
        self._summary()

    def disconnect_selected(self):
        if not self.selected_sid:
            return
        self._teardown_tunnel(self.selected_sid)
        self._update_sf_btn_state()

    def disconnect_all(self):
        for sid in list(self.tunnels.keys()):
            self._teardown_tunnel(sid)
        self._update_sf_btn_state()

    def server_add(self):
        self._flush_sf_to_selected()
        base = _default_server()
        base["id"] = _gen_sid()
        n = len(self.cfg["servers"]) + 1
        base["name"] = "服务器 %d" % n
        base["remote_port"] = 13389 + (n - 1) * 1000  # 默认错开端口，减少手动填冲突
        self.cfg["servers"].append(base)
        self._rebuild_tree()
        self._select_sid(base["id"])
        self.log("已新增「%s」。" % base["name"])
        self._update_foot()

    def server_delete(self):
        if not self.selected_sid:
            return
        s = find_server(self.cfg, self.selected_sid)
        name = s.get("name", "") if s else self.selected_sid
        if not messagebox.askyesno("删除确认",
                                   "确定删除服务器「%s」吗？\n（已连接的隧道会同时断开）" % name):
            return
        self._teardown_tunnel(self.selected_sid)
        self.cfg["servers"] = [x for x in self.cfg["servers"]
                               if x["id"] != self.selected_sid]
        if not self.cfg["servers"]:
            self.cfg["servers"] = [_default_server()]
        self._rebuild_tree()
        self._select_sid(self.cfg["servers"][0]["id"])
        self.log("已删除「%s」。" % name)
        self._update_foot()

    # -- 服务器端管理（经 SSH 通道）-------------------------------------
    def _server_ready(self):
        """检查能否进行服务器端管理操作。返回 True 表示可以继续。"""
        if SERVER_ADMIN is None:
            messagebox.showerror("功能不可用",
                                 "服务器端管理模块未加载（server_admin）。")
            return False
        if not self.selected_sid:
            messagebox.showwarning("未选择", "请先在左侧列表选中一台服务器。")
            return False
        if not self._is_connected(self.selected_sid):
            messagebox.showwarning("尚未连接",
                                   "请先连接选中的这台服务器，才能经 SSH 通道管理它。")
            return False
        s = find_server(self.cfg, self.selected_sid)
        if not s:
            return False
        if not s.get("host"):
            messagebox.showwarning("缺少信息", "请先填写服务器 IP / 域名。")
            return False
        if not dec_password(s.get("password", "")):
            messagebox.showwarning("缺少信息", "请填写 SSH 密码。")
            return False
        return True

    def _server_run(self, action, title, confirm_text, cmd_builder):
        """统一的服务器端操作入口：确认框 + 后台线程执行 + 实时回显。"""
        sid = self.selected_sid
        if not self._server_ready():
            return
        s = find_server(self.cfg, sid)
        if not messagebox.askyesno("确认操作 · %s" % (s.get("name", "")),
                                   confirm_text):
            return
        admin_cfg = {
            "host": s["host"],
            "ssh_port": int(s.get("ssh_port", 22)),
            "username": s.get("username", "root"),
            "password": dec_password(s.get("password", "")),
        }

        def worker():
            self.events.put(("srvlog", "========== %s · %s =========="
                             % (title, s.get("name", "")), "info"))
            admin = SERVER_ADMIN.ServerAdmin(
                admin_cfg,
                on_output=lambda x: self.events.put(("srvlog", x, "info")),
                on_state=lambda x, t: self.events.put(("srvstate", x, t)),
            )
            try:
                admin.connect()
                self.events.put(("srvlog", "✅ SSH 通道已建立（用于管理服务器）", "ok"))
                ok, out = cmd_builder(admin)
                if ok:
                    self.events.put(("srvlog", "✅ %s 完成。" % title, "ok"))
                else:
                    self.events.put(("srvlog",
                                     "⚠ %s 似乎未完全成功，请查看上方输出。" % title, "warn"))
            except Exception as exc:
                self.events.put(("srvlog", "❌ %s 失败：%s" % (title, exc), "err"))
            finally:
                admin.close()
                self.events.put(("srvstate", "idle", ""))
                self._refresh_server_installed(sid)

        threading.Thread(target=worker, daemon=True).start()

    def server_install(self):
        self._server_run(
            "install", "安装 / 更新服务器端",
            "即将通过 SSH 通道在服务器上安装（或更新）mstsc-relay 服务器端程序。\n\n"
            "操作会：\n"
            "  1. 把内嵌的服务器端程序上传到 /tmp\n"
            "  2. 在服务器上执行安装（注册 systemd 开机自启、写入默认配置）\n\n"
            "如果服务器上已安装旧版本，这会就地更新它。\n\n"
            "确定要继续吗？",
            lambda a: a.install(),
        )

    def server_update_cn(self):
        self._server_run(
            "update-cn", "刷新 CN 段数据",
            "即将在服务器上刷新中国大陆 IP 段数据（多数据源，含国内镜像）。\n\n"
            "确定要继续吗？",
            lambda a: a.update_cn(),
        )

    def server_uninstall(self):
        self._server_run(
            "uninstall", "卸载服务器端",
            "即将在服务器上卸载 mstsc-relay 服务器端程序（保留配置可选）。\n\n"
            "⚠ 卸载后别人将无法通过这台服务器连入你的远程桌面，直到重新安装。\n\n"
            "确定要卸载吗？",
            lambda a: a.uninstall(),
        )

    def server_status(self):
        self._server_run(
            "status", "查看服务器端状态",
            "即将在服务器上查询 mstsc-relay 的运行状态。\n\n确定继续吗？",
            lambda a: a.status(),
        )

    def _refresh_server_installed(self, sid=None):
        """在后台查询某台服务器是否已安装 mstsc-relay，更新界面提示。"""
        sid = sid or self.selected_sid
        if not sid or not self._is_connected(sid):
            return
        s = find_server(self.cfg, sid)
        if not s:
            return

        def worker():
            admin_cfg = {
                "host": s["host"],
                "ssh_port": int(s.get("ssh_port", 22)),
                "username": s.get("username", "root"),
                "password": dec_password(s.get("password", "")),
            }
            try:
                admin = SERVER_ADMIN.ServerAdmin(admin_cfg)
                admin.connect()
                installed = admin.is_installed()
                admin.close()
                self.events.put(("srvinstalled", sid, installed))
            except Exception:
                self.events.put(("srvinstalled", sid, None))

        threading.Thread(target=worker, daemon=True).start()

    def _on_srv_installed(self, sid, installed):
        if sid != self.selected_sid:
            return
        if installed is None:
            self.lbl_srv_state.configure(text="（未能查询服务器安装状态）")
        elif installed:
            self.lbl_srv_state.configure(text="✅ 服务器已安装 mstsc-relay")
        else:
            self.lbl_srv_state.configure(text="⚠ 服务器尚未安装 mstsc-relay（可点「安装/更新服务器」）")

    def on_close(self):
        """点窗口 ✕：有托盘就收进托盘，不退出。"""
        if self.tray and not self._really_quit:
            first = not getattr(self, "_tray_hinted", False)
            self._tray_hinted = True
            self.hide_to_tray()
            if first:
                # 第一次关闭时明确告知，避免用户以为程序被关掉了
                try:
                    self.tray.balloon(
                        "程序仍在后台运行",
                        "隧道没有断开，别人还能连进来。\n"
                        "要重新打开：双击右下角托盘图标。\n"
                        "要彻底退出：右键托盘图标 → 退出。")
                except Exception:
                    pass
            return
        self.request_quit(force_ask=True)


# ---------------------------------------------------------------------------
def single_instance():
    """同一台电脑只允许开一个，避免抢同一个转发端口。"""
    if os.name != "nt":
        return None
    try:
        from ctypes import wintypes as wt
        kernel32 = ctypes.windll.kernel32
        # 必须显式声明签名，否则 64 位 HANDLE 被默认 c_int 截断
        kernel32.CreateMutexW.argtypes = [wt.c_void_p, wt.BOOL, wt.LPCWSTR]
        kernel32.CreateMutexW.restype = wt.HANDLE
        kernel32.GetLastError.argtypes = []
        kernel32.GetLastError.restype = wt.DWORD
        handle = kernel32.CreateMutexW(None, False, "Global\\mstsc-tunnel-single")
        if kernel32.GetLastError() == 183:  # ERROR_ALREADY_EXISTS
            return None
        return handle
    except Exception:
        return True


def _install_global_error_hooks(root):
    """把 Python / Tk 回调里的异常都写进日志，避免静默崩溃无从排查。"""
    def py_hook(exc_type, exc, tb):
        try:
            log_line("未捕获异常：\n" + "".join(
                traceback.format_exception(exc_type, exc, tb)))
        except Exception:
            pass
    sys.excepthook = py_hook

    def tk_hook(exc, val, tb):
        try:
            log_line("Tk回调异常：\n" + "".join(
                traceback.format_exception(exc, val, tb)))
        except Exception:
            pass
    try:
        root.report_callback_exception = tk_hook
    except Exception:
        pass


def main():
    minimized = "--minimized" in sys.argv or "--tray" in sys.argv
    guard = single_instance()
    if guard is None:
        try:
            import tkinter.messagebox as mb
            r = tk.Tk()
            r.withdraw()
            mb.showinfo(APP_TITLE, "程序已经在运行了（请看任务栏或托盘区）。")
            r.destroy()
        except Exception:
            pass
        return 0

    root = tk.Tk()
    _install_global_error_hooks(root)
    try:
        # 高 DPI 下界面不糊（Win10/11）
        try:
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            try:
                ctypes.windll.user32.SetProcessDPIAware()
            except Exception:
                pass
        root.tk.call("tk", "scaling", 1.25)
        app = App(root, start_minimized=minimized)
        # 紧急强制退出热键：即使托盘崩了也能退出（绕过托盘/事件泵）
        def _emergency_quit(_e=None):
            log_line("已按 Ctrl+Alt+Q 强制退出。")
            try:
                app.request_quit(force_ask=False)
            except Exception:
                try:
                    root.destroy()
                except Exception:
                    pass
        try:
            root.bind_all("<Control-Alt-q>", _emergency_quit)
        except Exception:
            pass
        if app.start_minimized:
            # 启动即隐藏到托盘（有托盘才隐藏，否则最小化到任务栏，别丢窗口）
            if app.tray:
                root.after(300, lambda: app.hide_to_tray(silent=True))
            else:
                root.iconify()
        root.mainloop()
    except Exception:
        err = traceback.format_exc()
        log_line(err)
        try:
            messagebox.showerror("程序出错", err[-1500:])
        except Exception:
            pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
