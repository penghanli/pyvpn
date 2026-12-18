"""macOS desktop client. Tk and profile storage never run as root."""

from __future__ import annotations

import logging
import os
import queue
import subprocess
import sys
import tempfile
import tkinter as tk
from dataclasses import dataclass
from logging.handlers import RotatingFileHandler
from pathlib import Path
from tkinter import messagebox, ttk

from .desktop_gui import ACCENT, ACCENT_DARK, MUTED, SURFACE, TEXT, WARNING, DesktopApp
from .macos_session import MacSession
from .profiles import ProfileError, ServerProfile, add_profile, selected_profile


VERSION = "0.1.0-r2"
LOG = logging.getLogger("pyvpn.macos")


@dataclass(frozen=True)
class MacPaths:
    data_dir: Path
    log: Path

    @property
    def profiles(self) -> Path:
        return self.data_dir / "servers.json"

    @classmethod
    def current_user(cls) -> MacPaths:
        library = Path.home() / "Library"
        return cls(library / "Application Support/pyvpn", library / "Logs/pyvpn/client.log")


class PyVpnMacApp(DesktopApp):
    platform_name = "macOS"
    subtitle = "macOS 客户端 · 仅 IPv4 · 无断线保护"
    version = VERSION
    ui_font = "PingFang SC"
    header_font = "Helvetica Neue"
    ui_size = 13
    default_tun = "auto"

    def __init__(self, root: tk.Tk, paths: MacPaths):
        self.root = root
        self.paths = paths
        self.session: MacSession | None = None
        self.connection_state = "disconnected"
        self._init_desktop()
        if sys.platform == "darwin":
            root.createcommand("tk::mac::Quit", self._on_close)
            root.createcommand("tk::mac::ShowAbout", self._show_about)

    def _configure_styles(self) -> None:
        style = ttk.Style(self.root)
        if sys.platform == "darwin":
            style.theme_use("clam")
        super()._configure_styles()
        style.configure("TButton", padding=(11, 7), width=7, background=SURFACE, foreground=TEXT)
        style.configure("TCheckbutton", background=SURFACE, foreground=TEXT)
        style.configure("Treeview", background=SURFACE, fieldbackground=SURFACE, foreground=TEXT)
        style.map("Treeview", background=[("selected", ACCENT)], foreground=[("selected", SURFACE)])
        style.configure("Treeview.Heading", padding=6)
        style.configure("Accent.TButton", background=ACCENT, foreground=SURFACE, width=10)
        style.map("Accent.TButton", background=[("disabled", MUTED), ("active", ACCENT_DARK)])

    def _connect_button(self, connection):
        return ttk.Button(connection, style="Accent.TButton", command=self.toggle_connection)

    def _is_running(self) -> bool:
        return self.session is not None

    def toggle_connection(self) -> None:
        if self._is_running():
            self.pending_reconnect = False
            self._request_disconnect()
        else:
            self._connect()

    def _connect(self) -> None:
        if self.session or self.close_after_stop:
            return
        try:
            profile = selected_profile(self.paths.profiles)
        except ProfileError as exc:
            messagebox.showerror("节点信息错误", str(exc), parent=self.root)
            return
        self.session = MacSession(profile)
        self.connection_state = "authorizing"
        LOG.info("authorizing node=%s", profile.server_id)
        self._refresh_process_state()
        self.session.start()

    def _request_disconnect(self) -> None:
        if self.session:
            self.connection_state = "disconnecting"
            self.session.stop.set()
            self._refresh_process_state()

    def _refresh_process_state(self) -> None:
        label, color, action = {
            "disconnected": ("未连接", MUTED, "连接"),
            "authorizing": ("等待系统授权", WARNING, "取消"),
            "connecting": ("正在连接", WARNING, "取消"),
            "connected": ("已连接", ACCENT, "断开"),
            "reconnecting": ("正在重连", WARNING, "断开"),
            "disconnecting": ("正在断开", WARNING, "断开中"),
        }[self.connection_state]
        self.status_label.configure(text=label, foreground=color)
        self.connect_button.configure(text=action)
        self._update_controls()

    def _poll_process(self) -> None:
        while self.session:
            try:
                event, detail = self.session.events.get_nowait()
            except queue.Empty:
                break
            LOG.info("%s %s", event, detail)
            if event == "done":
                self.session = None
                self.connection_state = "disconnected"
                if self.close_after_stop:
                    self.root.destroy()
                    return
                self._refresh_process_state()
                if self.pending_reconnect:
                    self.pending_reconnect = False
                    self._connect()
                break
            if self.connection_state == "disconnecting":
                continue
            if event == "error":
                messagebox.showerror("VPN 连接失败", detail, parent=self.root)
            elif event in ("connected", "connecting", "reconnecting"):
                self.connection_state = event
                self._refresh_process_state()
                if event == "reconnecting":
                    self.status_label.configure(text=detail)
        self.root.after(150, self._poll_process)

    def _on_close(self) -> None:
        if self.session:
            self.pending_reconnect = False
            self.close_after_stop = True
            self._request_disconnect()
        else:
            self.root.destroy()

    def _open_logs(self) -> None:
        subprocess.Popen(["/usr/bin/open", str(self.paths.log)])

    def _show_about(self) -> None:
        messagebox.showinfo(
            "关于 pyvpn", f"pyvpn macOS {VERSION}\n\n"
            "仅代理 IPv4。IPv6 和断线重连期间的流量可能走本地网络。\n"
            "测速显示控制端口延迟，不代表下载速度。\n\n"
            f"节点文件：{self.paths.profiles}\n日志：{self.paths.log}",
            parent=self.root,
        )


def _smoke_test(root: tk.Tk) -> int:
    root.withdraw()
    with tempfile.TemporaryDirectory() as directory:
        paths = MacPaths(Path(directory), Path(directory) / "client.log")
        for name in ("first", "second"):
            add_profile(paths.profiles, ServerProfile(
                name, "127.0.0.1", 8443, "test-only", "sha256:" + "0" * 64,
            ), make_active=name == "first")
        app = PyVpnMacApp(root, paths)
        root.update_idletasks()
        assert len(app.tree.get_children()) == 2
        app.tree.selection_set("second")
        app.switch_node()
        assert selected_profile(paths.profiles).server_id == "second"
        assert app.connect_button.cget("text") == "连接"
        app._on_close()
    return 0


def main() -> int:
    if "--smoke-test" in sys.argv:
        return _smoke_test(tk.Tk())
    if sys.platform != "darwin" or os.geteuid() == 0:
        return 1
    import fcntl

    os.umask(0o077)
    paths = MacPaths.current_user()
    root = tk.Tk()
    try:
        for directory in (paths.data_dir, paths.log.parent):
            directory.mkdir(parents=True, exist_ok=True, mode=0o700)
            directory.chmod(0o700)
        if paths.profiles.exists():
            paths.profiles.chmod(0o600)
        lock = (paths.data_dir / "app.lock").open("a")
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        handler = RotatingFileHandler(paths.log, maxBytes=512_000, backupCount=2, encoding="utf-8")
    except BlockingIOError:
        messagebox.showinfo("pyvpn", "pyvpn 已在运行。", parent=root)
        return 0
    except OSError as exc:
        messagebox.showerror("无法初始化 pyvpn", str(exc), parent=root)
        return 1
    with lock:
        handler.setFormatter(logging.Formatter("%(asctime)s %(message)s"))
        LOG.addHandler(handler)
        LOG.setLevel(logging.INFO)
        LOG.info("pyvpn macOS %s", VERSION)
        PyVpnMacApp(root, paths)
        root.mainloop()
    return 0
