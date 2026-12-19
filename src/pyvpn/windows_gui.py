"""Portable Windows desktop client for pyvpn."""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import os
import subprocess
import sys
import tempfile
import threading
import time
import traceback
import uuid
from datetime import datetime
from pathlib import Path

import tkinter as tk
from tkinter import messagebox, ttk

from .client import async_main as client_async_main
from .desktop_gui import ACCENT, DANGER, MUTED, SURFACE, WARNING, DesktopApp
from .errors import PlatformError, TunnelUnavailableError
from .profiles import ProfileError, ServerProfile, add_profile
from .routes import resolve_ipv4
from .windows_app import (
    WINDOWS_APP_VERSION,
    WindowsAppPaths,
    begin_log_session,
    bundled_resource,
    configure_bundled_wintun,
    is_windows_admin,
    native_windows_architecture,
    process_is_running,
    protect_data_directory,
    read_pid,
    remove_pid_if_current,
    resolve_app_paths,
    tail_text,
    write_pid,
)
from .windows_guard import WindowsPublicGuard


RECONNECT_DELAYS = (0.5, 1, 2, 3, 5)
GUARD_STATUS_INTERVAL = 30
DEFAULT_GUI_TUN_NAME = "LocalNetwork"


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--worker", action="store_true")
    parser.add_argument("--smoke-test", action="store_true")
    parser.add_argument("--profiles", type=Path)
    parser.add_argument("--server-id")
    parser.add_argument("--pid-file", type=Path)
    parser.add_argument("--stop-file", type=Path)
    parser.add_argument("--ready-file", type=Path)
    parser.add_argument("--log-file", type=Path)
    parser.add_argument("--error-log-file", type=Path)
    parser.add_argument("--guard-server-ip")
    parser.add_argument("--guard-data-dir", type=Path)
    return parser


def _run_worker(args: argparse.Namespace) -> int:
    required = {
        "profiles": args.profiles,
        "server-id": args.server_id,
        "pid-file": args.pid_file,
        "stop-file": args.stop_file,
        "ready-file": args.ready_file,
        "log-file": args.log_file,
        "error-log-file": args.error_log_file,
    }
    missing = [name for name, value in required.items() if value is None]
    if missing:
        return 2

    args.log_file.parent.mkdir(parents=True, exist_ok=True)
    log_stream = args.log_file.open("a", encoding="utf-8", buffering=1)
    error_stream = args.error_log_file.open("a", encoding="utf-8", buffering=1)
    old_stdout = sys.stdout
    old_stderr = sys.stderr
    sys.stdout = log_stream
    sys.stderr = error_stream

    try:
        return _run_worker_with_logs(args)
    finally:
        sys.stdout = old_stdout
        sys.stderr = old_stderr
        log_stream.close()
        error_stream.close()


def _run_worker_with_logs(args: argparse.Namespace) -> int:
    configure_bundled_wintun()
    pid = os.getpid()
    write_pid(args.pid_file, pid)
    try:
        args.ready_file.unlink()
    except OSError:
        pass

    try:
        client_args = [
            "--profiles",
            str(args.profiles),
            "--server-id",
            args.server_id,
            "--client-id",
            _persistent_client_id(args.profiles.parent / "client.id"),
            "--stop-file",
            str(args.stop_file),
            "--ready-file",
            str(args.ready_file),
        ]
        if args.guard_server_ip and args.guard_data_dir:
            client_args.extend(
                [
                    "--server-ip-override",
                    args.guard_server_ip,
                    "--guard-data-dir",
                    str(args.guard_data_dir),
                ]
            )
        return _run_client_with_retries(client_args, args.stop_file)
    except SystemExit as exc:
        if exc.code not in (None, 0):
            print(str(exc), file=sys.stderr, flush=True)
        return int(exc.code) if isinstance(exc.code, int) else 1
    except Exception as exc:  # noqa: BLE001
        print(f"{type(exc).__name__}: {exc}", file=sys.stderr, flush=True)
        traceback.print_exc(file=sys.stderr)
        return 1
    finally:
        try:
            args.ready_file.unlink()
        except OSError:
            pass
        remove_pid_if_current(args.pid_file, pid)


def _persistent_client_id(path: Path) -> str:
    try:
        identifier = uuid.UUID(path.read_text(encoding="ascii").strip())
    except (OSError, ValueError):
        identifier = uuid.uuid4()
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary = path.with_suffix(path.suffix + ".tmp")
        temporary.write_text(str(identifier) + "\n", encoding="ascii")
        os.replace(temporary, path)
    machine_id = _machine_guid()
    return str(uuid.uuid5(identifier, machine_id)) if machine_id else str(identifier)


def _machine_guid() -> str | None:
    if os.name != "nt":
        return None
    try:
        import winreg

        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Cryptography",
            0,
            winreg.KEY_READ | winreg.KEY_WOW64_64KEY,
        ) as key:
            return str(winreg.QueryValueEx(key, "MachineGuid")[0])
    except (OSError, ValueError):
        return None


def _run_client_with_retries(client_args: list[str], stop_file: Path) -> int:
    def stop_requested() -> bool:
        if not stop_file.is_file():
            return False
        try:
            stop_file.unlink()
        except OSError:
            pass
        return True

    def reset_backoff() -> None:
        nonlocal attempt
        attempt = 0

    attempt = 0
    while True:
        if stop_requested():
            return 0
        timestamp = datetime.now().astimezone().isoformat(timespec="seconds")
        print(f"[{timestamp}] connection attempt {attempt + 1}", flush=True)
        try:
            asyncio.run(client_async_main(client_args, on_ready=reset_backoff))
            return 0
        except (
            TunnelUnavailableError,
            PlatformError,
            TimeoutError,
            ConnectionError,
            OSError,
            EOFError,
        ) as exc:
            if stop_requested():
                return 0
            delay = RECONNECT_DELAYS[min(attempt, len(RECONNECT_DELAYS) - 1)]
            attempt += 1
            timestamp = datetime.now().astimezone().isoformat(timespec="seconds")
            print(
                f"[{timestamp}] connection interrupted: {type(exc).__name__}: {exc}; "
                f"retrying in {delay}s",
                file=sys.stderr,
                flush=True,
            )
            deadline = time.monotonic() + delay
            while time.monotonic() < deadline:
                if stop_requested():
                    return 0
                time.sleep(min(0.2, max(0, deadline - time.monotonic())))


def _set_dpi_awareness() -> None:
    if os.name != "nt":
        return
    try:
        import ctypes

        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except (AttributeError, OSError):
        pass


class _SingleInstance:
    def __init__(self, key: str):
        self.handle = None
        self.already_running = False
        if os.name != "nt":
            return
        import ctypes

        name = "Local\\pyvpn-gui-" + hashlib.sha256(key.encode("utf-8")).hexdigest()[:20]
        kernel32 = ctypes.windll.kernel32
        kernel32.CreateMutexW.argtypes = [ctypes.c_void_p, ctypes.c_bool, ctypes.c_wchar_p]
        kernel32.CreateMutexW.restype = ctypes.c_void_p
        self.handle = kernel32.CreateMutexW(None, False, name)
        self.already_running = bool(self.handle and kernel32.GetLastError() == 183)

    def close(self) -> None:
        if self.handle and os.name == "nt":
            import ctypes

            kernel32 = ctypes.windll.kernel32
            kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
            kernel32.CloseHandle(self.handle)
            self.handle = None


class PyVpnWindowsApp(DesktopApp):
    platform_name = "Windows"
    header_font = "Segoe UI"
    version = WINDOWS_APP_VERSION
    default_tun = DEFAULT_GUI_TUN_NAME
    edit_tun = True

    def __init__(self, root: tk.Tk, paths: WindowsAppPaths, instance: _SingleInstance):
        self.root = root
        self.paths = paths
        self.instance = instance
        self.child: subprocess.Popen[bytes] | None = None
        self.connection_state = "disconnected"
        self.connected_server_id: str | None = None
        self.expected_stop = False
        self.last_running = False
        self.failure_reported_for: int | None = None
        self.log_start_offset = 0
        self.error_log_start_offset = 0
        self.guard = WindowsPublicGuard(paths.data_dir)
        try:
            self.guard_status = self.guard.status()
        except (OSError, PlatformError, ValueError):
            self.guard_status = "invalid"
        self.guard_active = self.guard_status != "absent"
        self.guard_status_revision = 0
        self.next_guard_check = time.monotonic() + GUARD_STATUS_INTERVAL
        self.guard_check_running = False
        self._init_desktop()

    def _platform_buttons(self, toolbar) -> None:
        self.release_button = ttk.Button(
            toolbar, text="解除保护", command=self.release_guard
        )
        self.release_button.pack(side="right", padx=(0, 8))

    def _update_controls(self) -> None:
        super()._update_controls()
        self.release_button.configure(
            state="normal" if self.guard_active and not self._running_pid() else "disabled"
        )

    def _can_test(self) -> bool:
        return not self.guard_active or self.connection_state == "connected"

    def _is_running(self) -> bool:
        return self._running_pid() is not None

    def _prepare_data_dir(self) -> None:
        super()._prepare_data_dir()
        if self.paths.data_dir.name == "pyvpn-data":
            protect_data_directory(self.paths.data_dir)

    def _worker_command(self, server_id: str, server_ip: str) -> list[str]:
        if getattr(sys, "frozen", False):
            command = [sys.executable]
        else:
            command = [sys.executable, str(Path(sys.argv[0]).resolve())]
        command.extend(
            [
                "--worker",
                "--profiles",
                str(self.paths.profiles),
                "--server-id",
                server_id,
                "--pid-file",
                str(self.paths.pid),
                "--stop-file",
                str(self.paths.stop),
                "--ready-file",
                str(self.paths.ready),
                "--log-file",
                str(self.paths.log),
                "--error-log-file",
                str(self.paths.error_log),
                "--guard-server-ip",
                server_ip,
                "--guard-data-dir",
                str(self.paths.data_dir),
            ]
        )
        return command

    def _running_pid(self) -> int | None:
        identity = read_pid(self.paths.pid)
        if identity and process_is_running(identity):
            return identity.pid
        if self.child is not None and self.child.poll() is None:
            return self.child.pid
        if self.paths.pid.is_file():
            try:
                self.paths.pid.unlink()
            except OSError:
                pass
        return None

    def toggle_connection(self) -> None:
        if self._running_pid():
            self._request_disconnect()
        else:
            self._connect()

    def _connect(self) -> None:
        try:
            store = self._load_store()
        except ProfileError as exc:
            messagebox.showerror("节点文件错误", str(exc), parent=self.root)
            return
        server_id = store.active_server_id
        if not server_id:
            messagebox.showinfo("没有当前节点", "请先添加节点并设为当前节点。", parent=self.root)
            return
        if self._running_pid():
            return
        profile = store.servers[server_id]
        if profile.bypass_ips:
            messagebox.showerror(
                "无法启用断线保护",
                "当前节点有直连绕过地址。请先在节点配置中清除 bypass_ips。",
                parent=self.root,
            )
            return
        try:
            self.paths.data_dir.mkdir(parents=True, exist_ok=True)
            self.log_start_offset = begin_log_session(self.paths.log, server_id)
            self.error_log_start_offset = begin_log_session(self.paths.error_log, server_id)
        except OSError as exc:
            messagebox.showerror("无法写入日志", str(exc), parent=self.root)
            return
        try:
            server_ip = resolve_ipv4(profile.server_host)
            self.guard.enable([server_ip])
            self.guard_active = True
            self.guard_status = "active"
            self.guard_status_revision += 1
        except (OSError, PlatformError) as exc:
            self._log_guard_event(self.paths.error_log, f"public guard activation failed: {exc}")
            detail = str(exc)
            if "New-NetFirewallRule" in detail and "0x80070057" in detail.lower():
                detail = (
                    "Windows 防火墙拒绝了断线保护规则参数（0x80070057）。\n"
                    "已取消连接，尚未向服务器认证。请点击“查看日志”检查 client.err.log。"
                )
            messagebox.showerror("无法启用断线保护", detail, parent=self.root)
            return
        self._log_guard_event(self.paths.log, f"public guard active: control server {server_ip}")
        for stale in (self.paths.stop, self.paths.ready, self.paths.pid):
            try:
                stale.unlink()
            except OSError:
                pass
        try:
            self.child = subprocess.Popen(
                self._worker_command(server_id, server_ip),
                cwd=self.paths.executable_dir,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
        except OSError as exc:
            messagebox.showerror(
                "无法启动", f"{exc}\n公网保护仍生效，可点击“解除保护”。", parent=self.root
            )
            return
        self.connected_server_id = server_id
        self.expected_stop = False
        self.failure_reported_for = None
        self.connection_state = "connecting"
        self.last_running = True
        self._refresh_process_state()

    def _request_disconnect(self) -> None:
        if not self._running_pid():
            self._refresh_process_state()
            return
        try:
            self.paths.stop.write_text("stop\n", encoding="ascii")
        except OSError as exc:
            messagebox.showerror("无法断开", str(exc), parent=self.root)
            return
        self.expected_stop = True
        self.connection_state = "disconnecting"
        self._refresh_process_state()

    def _poll_process(self) -> None:
        if not self.guard_check_running and time.monotonic() >= self.next_guard_check:
            self._check_guard_status()
        running_pid = self._running_pid()
        was_running = self.last_running
        self.last_running = running_pid is not None

        if running_pid:
            if self.connection_state == "disconnecting" or self.expected_stop:
                self.connection_state = "disconnecting"
            elif self.paths.ready.is_file():
                self.connection_state = "connected"
            else:
                self.connection_state = "connecting"
        else:
            previous_state = self.connection_state
            self.connection_state = "disconnected"
            try:
                self.paths.ready.unlink()
            except OSError:
                pass
            if self.pending_reconnect:
                self.pending_reconnect = False
                self.expected_stop = False
                self.root.after(350, self._connect)
            elif self.close_after_stop:
                if self._disable_guard():
                    self._destroy()
                    return
                self.close_after_stop = False
            elif self.expected_stop and self.guard_active:
                self._disable_guard()
            elif (
                was_running
                and not self.expected_stop
                and previous_state in {"connecting", "connected"}
            ):
                self._show_worker_failure()
            self.expected_stop = False
        self._refresh_process_state()
        self.root.after(500, self._poll_process)

    def _refresh_process_state(self) -> None:
        state = self.connection_state
        server = self.connected_server_id or ""
        if self.guard_status == "invalid" or (
            state in {"connecting", "connected"} and self.guard_status != "active"
        ):
            self.status_label.configure(text="保护规则失效", foreground=DANGER)
            self.connect_button.configure(text="断开" if state == "connected" else "取消连接")
        elif state == "connected":
            label = f"已连接 {server}" if server else "已连接"
            self.status_label.configure(text=label, foreground=ACCENT)
            self.connect_button.configure(text="断开", state="normal")
        elif state == "connecting":
            retrying = "connection interrupted:" in tail_text(
                self.paths.error_log,
                max_bytes=1024,
                start_offset=self.error_log_start_offset,
            )
            verb = "正在重连" if retrying else "正在连接"
            label = f"{verb} {server}..." if server else f"{verb}..."
            self.status_label.configure(text=label, foreground=WARNING)
            self.connect_button.configure(text="取消连接", state="normal")
        elif state == "disconnecting":
            self.status_label.configure(text="正在断开...", foreground=WARNING)
            self.connect_button.configure(text="断开中...", state="disabled")
        else:
            self.status_label.configure(
                text="公网保护规则已启用" if self.guard_active else "未连接",
                foreground=WARNING if self.guard_active else MUTED,
            )
            self.connect_button.configure(text="连接")
        self._update_controls()

    def _show_worker_failure(self) -> None:
        pid = self.child.pid if self.child is not None else None
        if pid is not None and self.failure_reported_for == pid:
            return
        self.failure_reported_for = pid
        error_text = tail_text(self.paths.error_log, start_offset=self.error_log_start_offset)
        log_text = tail_text(self.paths.log, start_offset=self.log_start_offset)
        detail = error_text or log_text
        detail = (
            detail.strip().splitlines()[-1]
            if detail.strip()
            else "连接进程已退出，请检查服务器地址、Token 和证书指纹。"
        )
        messagebox.showerror("VPN 连接失败", detail, parent=self.root)

    def _open_logs(self) -> None:
        try:
            self.paths.data_dir.mkdir(parents=True, exist_ok=True)
            os.startfile(self.paths.data_dir)
        except OSError as exc:
            messagebox.showerror("无法打开日志", str(exc), parent=self.root)

    def _disable_guard(self) -> bool:
        try:
            self.guard.disable()
        except PlatformError as exc:
            messagebox.showerror("解除保护失败", str(exc), parent=self.root)
            return False
        self.guard_active = False
        self.guard_status = "absent"
        self.guard_status_revision += 1
        self._log_guard_event(self.paths.log, "public guard disabled by user")
        return True

    def _check_guard_status(self) -> None:
        self.guard_check_running = True
        self.next_guard_check = time.monotonic() + GUARD_STATUS_INTERVAL
        revision = self.guard_status_revision

        def check() -> None:
            try:
                status = self.guard.status()
            except (OSError, PlatformError, ValueError):
                status = "invalid"

            def finish() -> None:
                if revision != self.guard_status_revision:
                    self.guard_check_running = False
                    return
                previous = self.guard_status
                self.guard_status = status
                self.guard_active = status != "absent"
                self.guard_check_running = False
                if status != previous:
                    self._log_guard_event(self.paths.error_log, f"public guard status: {status}")
                self._refresh_process_state()

            try:
                self.root.after(0, finish)
            except tk.TclError:
                pass

        threading.Thread(target=check, name="pyvpn-guard-status", daemon=True).start()

    @staticmethod
    def _log_guard_event(path: Path, message: str) -> None:
        try:
            with path.open("a", encoding="utf-8") as stream:
                stream.write(f"[{datetime.now().astimezone().isoformat(timespec='seconds')}] {message}\n")
        except OSError:
            pass

    def release_guard(self) -> None:
        if self._running_pid() or not self.guard_active:
            return
        if self._disable_guard():
            self._refresh_process_state()

    def _show_about(self) -> None:
        dialog = tk.Toplevel(self.root)
        dialog.title("关于 pyvpn")
        dialog.geometry("650x470")
        dialog.minsize(520, 360)
        dialog.transient(self.root)
        dialog.configure(background=SURFACE)
        frame = ttk.Frame(dialog, padding=20, style="Surface.TFrame")
        frame.pack(fill="both", expand=True)
        ttk.Label(
            frame,
            text=f"pyvpn {WINDOWS_APP_VERSION}",
            style="Surface.TLabel",
            font=("Segoe UI", 18, "bold"),
        ).pack(anchor="w")
        ttk.Label(
            frame,
            text="单文件 Windows x64 客户端。测速为 TCP 控制端口往返建立时间，不代表下载带宽。",
            style="Hint.TLabel",
            wraplength=590,
        ).pack(anchor="w", pady=(6, 12))
        text = tk.Text(frame, wrap="word", relief="solid", borderwidth=1, font=("Consolas", 9))
        text.pack(fill="both", expand=True)
        notices = []
        for relative in (
            "THIRD_PARTY_NOTICES.txt",
            "licenses/LICENSE.txt",
            "licenses/WINTUN-LICENSE.txt",
            "windows_gui/THIRD_PARTY_NOTICES.txt",
        ):
            path = bundled_resource(relative)
            if path.is_file():
                notices.append(path.read_text(encoding="utf-8", errors="replace"))
        notice_text = "\n\n".join(dict.fromkeys(notices))
        text.insert(
            "1.0",
            notice_text or "Third-party notices are unavailable in this development run.",
        )
        text.configure(state="disabled")
        ttk.Button(frame, text="关闭", command=dialog.destroy).pack(anchor="e", pady=(12, 0))

    def _on_close(self) -> None:
        if self._running_pid():
            if not messagebox.askyesno("退出 pyvpn", "VPN 仍在连接。断开 VPN 并退出？", parent=self.root):
                return
            self.pending_reconnect = False
            self.close_after_stop = True
            self._request_disconnect()
            return
        if self.guard_active:
            choice = messagebox.askyesnocancel(
                "退出 pyvpn",
                "公网保护仍在阻断直连。退出前解除保护吗？\n选择“否”会保留断网保护。",
                parent=self.root,
            )
            if choice is None or (choice and not self._disable_guard()):
                return
        self._destroy()

    def _destroy(self) -> None:
        self.instance.close()
        self.root.destroy()


def _smoke_test() -> int:
    _set_dpi_awareness()
    with tempfile.TemporaryDirectory(prefix="pyvpn-windows-gui-") as temporary:
        app_root = Path(temporary)
        paths = resolve_app_paths(
            app_root,
            environment={"PYVPN_GUI_DATA_DIR": str(app_root / "data")},
        )
        add_profile(
            paths.profiles,
            ServerProfile(
                server_id="smoke-test",
                server_host="127.0.0.1",
                control_port=8443,
                token="smoke-test-token",
                cert_fingerprint="sha256:" + "a" * 64,
            ),
            make_active=True,
        )
        root = tk.Tk()
        root.withdraw()
        instance = _SingleInstance(str(paths.data_dir).lower())
        app = PyVpnWindowsApp(root, paths, instance)
        root.update_idletasks()
        if app.tree.get_children() != ("smoke-test",):
            raise RuntimeError("Windows GUI did not render the smoke-test profile")
        if os.environ.get("PYVPN_GUI_PREVIEW") == "1":
            root.deiconify()
            root.after(8000, app._destroy)
            root.mainloop()
        else:
            app._destroy()
    if sys.stdout is not None:
        print("Windows GUI smoke test passed")
    return 0


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    if args.worker:
        return _run_worker(args)
    if args.smoke_test:
        return _smoke_test()
    if os.name != "nt":
        raise SystemExit("The pyvpn desktop client requires Windows 10 or Windows 11.")

    _set_dpi_awareness()
    executable_dir = (
        Path(sys.executable).resolve().parent
        if getattr(sys, "frozen", False)
        else Path(sys.argv[0]).resolve().parent
    )
    paths = resolve_app_paths(executable_dir)
    instance = _SingleInstance(str(paths.data_dir).lower())
    root = tk.Tk()
    if instance.already_running:
        root.withdraw()
        messagebox.showinfo("pyvpn", "pyvpn 已经在运行。", parent=root)
        instance.close()
        root.destroy()
        return 0
    native_arch = native_windows_architecture()
    if native_arch not in {"amd64", "x86_64"}:
        root.withdraw()
        messagebox.showerror(
            "不支持的 Windows 架构",
            f"此版本仅支持 Windows x64 (AMD64)，当前系统架构为 {native_arch}。",
            parent=root,
        )
        instance.close()
        root.destroy()
        return 1
    if not is_windows_admin():
        root.withdraw()
        messagebox.showerror("需要管理员权限", "请右键 pyvpn.exe，选择“以管理员身份运行”。", parent=root)
        instance.close()
        root.destroy()
        return 1
    configure_bundled_wintun()
    PyVpnWindowsApp(root, paths, instance)
    root.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
