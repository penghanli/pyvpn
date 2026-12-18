"""Shared desktop widgets for the macOS and Windows clients."""

from __future__ import annotations

import os
import threading
import tkinter as tk
from concurrent.futures import ThreadPoolExecutor, as_completed
from tkinter import font, messagebox, ttk

from .auth import normalize_fingerprint
from .profiles import (
    ProfileError,
    ServerProfile,
    add_profile,
    load_profile_store,
    probe_latency_ms,
    remove_profile,
    select_profile,
)


APP_TITLE = "pyvpn"
BG = "#f4f6f8"
SURFACE = "#ffffff"
TEXT = "#17212b"
MUTED = "#66727d"
ACCENT = "#087f73"
ACCENT_DARK = "#05665d"
DANGER = "#b42318"
WARNING = "#9a6700"


class ProfileDialog(tk.Toplevel):
    def __init__(
        self,
        parent: tk.Misc,
        *,
        existing: ServerProfile | None,
        suggested_id: str,
        make_active: bool,
        default_tun: str,
        edit_tun: bool,
    ):
        super().__init__(parent)
        self.result: tuple[ServerProfile, bool] | None = None
        self.existing = existing
        self.title("编辑节点" if existing else "添加节点")
        self.configure(background=SURFACE)
        self.resizable(False, False)
        self.transient(parent)

        self.server_id = tk.StringVar(value=existing.server_id if existing else suggested_id)
        self.server_host = tk.StringVar(value=existing.server_host if existing else "")
        self.control_port = tk.StringVar(
            value=str(existing.control_port if existing else 8443)
        )
        self.token = tk.StringVar()
        self.fingerprint = tk.StringVar(
            value=existing.cert_fingerprint if existing else "sha256:"
        )
        self.tun_name = tk.StringVar(
            value=existing.tun_name if existing else default_tun
        )
        self.make_active = tk.BooleanVar(value=make_active)
        self.show_token = tk.BooleanVar(value=False)

        body = ttk.Frame(self, padding=(24, 22, 24, 12), style="Surface.TFrame")
        body.grid(row=0, column=0, sticky="nsew")
        body.columnconfigure(1, weight=1)

        fields = (
            ("节点 ID", self.server_id),
            ("服务器地址", self.server_host),
            ("控制端口", self.control_port),
            ("共享 Token", self.token),
            ("证书 SHA-256", self.fingerprint),
        )
        if edit_tun:
            fields += (("本机网卡名称", self.tun_name),)
        self.entries: list[ttk.Entry] = []
        for row, (label, variable) in enumerate(fields):
            ttk.Label(body, text=label, style="Surface.TLabel").grid(
                row=row, column=0, sticky="w", padx=(0, 14), pady=7
            )
            entry = ttk.Entry(body, textvariable=variable, width=58)
            entry.grid(row=row, column=1, sticky="ew", pady=7)
            self.entries.append(entry)

        if existing:
            self.entries[0].state(["disabled"])
        self.entries[3].configure(show="*")
        token_hint = "留空则保留原 Token" if existing else "Token 仅保存在本机节点文件中"
        ttk.Label(body, text=token_hint, style="Hint.TLabel").grid(
            row=6, column=1, sticky="w", pady=(0, 5)
        )
        ttk.Checkbutton(
            body,
            text="显示 Token",
            variable=self.show_token,
            command=self._toggle_token,
        ).grid(row=7, column=1, sticky="w", pady=(2, 4))
        ttk.Checkbutton(
            body,
            text="保存后设为当前节点",
            variable=self.make_active,
        ).grid(row=8, column=1, sticky="w", pady=(2, 10))

        footer = ttk.Frame(self, padding=(24, 12, 24, 20), style="Surface.TFrame")
        footer.grid(row=1, column=0, sticky="ew")
        footer.columnconfigure(0, weight=1)
        ttk.Button(footer, text="取消", command=self.destroy).grid(row=0, column=1, padx=(0, 8))
        ttk.Button(footer, text="保存", style="Accent.TButton", command=self._save).grid(
            row=0, column=2
        )

        self.bind("<Escape>", lambda _event: self.destroy())
        self.bind("<Return>", lambda _event: self._save())
        self.protocol("WM_DELETE_WINDOW", self.destroy)
        self.grab_set()
        self.update_idletasks()
        x = parent.winfo_rootx() + max(0, (parent.winfo_width() - self.winfo_width()) // 2)
        y = parent.winfo_rooty() + max(0, (parent.winfo_height() - self.winfo_height()) // 3)
        self.geometry(f"+{x}+{y}")
        self.entries[1 if existing else 0].focus_set()

    def _toggle_token(self) -> None:
        self.entries[3].configure(show="" if self.show_token.get() else "*")

    def _save(self) -> None:
        try:
            port = int(self.control_port.get().strip())
            token = self.token.get()
            if self.existing is not None and not token.strip():
                token = self.existing.token
            profile = ServerProfile(
                server_id=self.server_id.get().strip(),
                server_host=self.server_host.get().strip(),
                control_port=port,
                token=token,
                cert_fingerprint=normalize_fingerprint(self.fingerprint.get()),
                tun_name=self.tun_name.get().strip(),
                mtu=self.existing.mtu if self.existing else 1280,
                no_dns=self.existing.no_dns if self.existing else False,
                bypass_ips=self.existing.bypass_ips if self.existing else (),
            )
        except (ProfileError, ValueError) as exc:
            messagebox.showerror("节点信息无效", str(exc), parent=self)
            return
        self.result = (profile, self.make_active.get())
        self.destroy()


class DesktopApp:
    """Node management is shared. The platform owns the tunnel and its lifecycle."""

    edit_tun = False
    subtitle = ""
    ui_font = "Microsoft YaHei UI"
    ui_size = 10

    def _init_desktop(self) -> None:
        self.latencies: dict[str, float | None | str] = {}
        self.testing = False
        self.pending_reconnect = False
        self.close_after_stop = False
        self.root.title(f"{APP_TITLE} - {self.platform_name} 客户端")
        self.root.geometry("880x590")
        self.root.minsize(760, 500)
        self.root.configure(background=BG)
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        self._configure_styles()
        self._build_ui()
        self._refresh_profiles()
        self._refresh_process_state()
        self.root.after(500, self._poll_process)

        if not self.paths.profiles.exists():
            self.root.after(250, self.add_node)

    def _configure_styles(self) -> None:
        default_font = font.nametofont("TkDefaultFont")
        default_font.configure(family=self.ui_font, size=self.ui_size)
        font.nametofont("TkTextFont").configure(family=self.ui_font, size=self.ui_size)
        font.nametofont("TkHeadingFont").configure(
            family=self.ui_font, size=self.ui_size, weight="bold"
        )
        style = ttk.Style(self.root)
        if "vista" in style.theme_names():
            style.theme_use("vista")
        style.configure("App.TFrame", background=BG)
        style.configure("Surface.TFrame", background=SURFACE)
        style.configure("App.TLabel", background=BG, foreground=TEXT)
        style.configure("Surface.TLabel", background=SURFACE, foreground=TEXT)
        style.configure(
            "Hint.TLabel",
            background=SURFACE,
            foreground=MUTED,
            font=(self.ui_font, self.ui_size - 1),
        )
        style.configure(
            "Header.TLabel",
            background=BG,
            foreground=TEXT,
            font=(self.header_font, 25, "bold"),
        )
        style.configure(
            "Subtitle.TLabel",
            background=BG,
            foreground=MUTED,
            font=(self.ui_font, self.ui_size),
        )
        style.configure("Treeview", rowheight=34, borderwidth=0, font=(self.ui_font, self.ui_size))
        style.configure("Treeview.Heading", font=(self.ui_font, self.ui_size, "bold"))
        style.configure("Accent.TButton", foreground=ACCENT, padding=(18, 9))
        style.configure("Danger.TButton", foreground=DANGER)

    def _build_ui(self) -> None:
        outer = ttk.Frame(self.root, padding=(26, 20, 26, 16), style="App.TFrame")
        outer.pack(fill="both", expand=True)
        outer.columnconfigure(0, weight=1)
        outer.rowconfigure(2, weight=1)

        header = ttk.Frame(outer, style="App.TFrame")
        header.grid(row=0, column=0, sticky="ew", pady=(0, 16))
        header.columnconfigure(1, weight=1)
        ttk.Label(header, text="pyvpn", style="Header.TLabel").grid(row=0, column=0, sticky="w")
        ttk.Label(header, text=self.subtitle or f"{self.platform_name} 客户端", style="Subtitle.TLabel").grid(
            row=1, column=0, sticky="w"
        )
        self.status_label = tk.Label(
            header,
            text="未连接",
            background=BG,
            foreground=MUTED,
            font=(self.ui_font, self.ui_size, "bold"),
        )
        self.status_label.grid(row=0, column=1, rowspan=2, sticky="e", padx=(18, 12))
        ttk.Button(header, text="关于", command=self._show_about).grid(
            row=0, column=2, rowspan=2, sticky="e"
        )

        toolbar = ttk.Frame(outer, style="App.TFrame")
        toolbar.grid(row=1, column=0, sticky="ew", pady=(0, 10))
        self.add_button = ttk.Button(toolbar, text="添加", command=self.add_node)
        self.add_button.pack(side="left")
        self.edit_button = ttk.Button(toolbar, text="编辑", command=self.edit_node)
        self.edit_button.pack(side="left", padx=(8, 0))
        self.delete_button = ttk.Button(
            toolbar,
            text="删除",
            style="Danger.TButton",
            command=self.delete_node,
        )
        self.delete_button.pack(side="left", padx=(8, 0))
        self.switch_button = ttk.Button(toolbar, text="设为当前", command=self.switch_node)
        self.switch_button.pack(side="left", padx=(8, 0))
        self.speed_button = ttk.Button(toolbar, text="测速", command=self.test_all_latency)
        self.speed_button.pack(side="right")
        ttk.Button(toolbar, text="查看日志", command=self._open_logs).pack(
            side="right", padx=(0, 8)
        )
        self._platform_buttons(toolbar)

        table_frame = ttk.Frame(outer, style="Surface.TFrame", padding=1)
        table_frame.grid(row=2, column=0, sticky="nsew")
        table_frame.columnconfigure(0, weight=1)
        table_frame.rowconfigure(0, weight=1)
        self.tree = ttk.Treeview(
            table_frame,
            columns=("active", "server_id", "endpoint", "latency"),
            show="headings",
            selectmode="browse",
        )
        self.tree.heading("active", text="状态")
        self.tree.heading("server_id", text="节点 ID")
        self.tree.heading("endpoint", text="服务器")
        self.tree.heading("latency", text="控制延迟")
        self.tree.column("active", width=80, minwidth=70, anchor="center", stretch=False)
        self.tree.column("server_id", width=180, minwidth=130)
        self.tree.column("endpoint", width=360, minwidth=220)
        self.tree.column("latency", width=130, minwidth=110, anchor="center", stretch=False)
        self.tree.grid(row=0, column=0, sticky="nsew")
        scrollbar = ttk.Scrollbar(table_frame, orient="vertical", command=self.tree.yview)
        scrollbar.grid(row=0, column=1, sticky="ns")
        self.tree.configure(yscrollcommand=scrollbar.set)
        self.tree.bind("<<TreeviewSelect>>", lambda _event: self._update_controls())
        self.tree.bind("<Double-1>", lambda _event: self.switch_node())

        connection = ttk.Frame(outer, style="Surface.TFrame", padding=(18, 15))
        connection.grid(row=3, column=0, sticky="ew", pady=(14, 0))
        connection.columnconfigure(0, weight=1)
        self.active_title = ttk.Label(connection, text="当前节点：未设置", style="Surface.TLabel")
        self.active_title.grid(row=0, column=0, sticky="w")
        self.active_endpoint = ttk.Label(connection, text="请先添加节点", style="Hint.TLabel")
        self.active_endpoint.grid(row=1, column=0, sticky="w", pady=(4, 0))
        self.connect_button = self._connect_button(connection)
        self.connect_button.grid(row=0, column=1, rowspan=2, sticky="e", padx=(22, 0))

        self.footer_text = tk.StringVar(value="")
        ttk.Label(outer, textvariable=self.footer_text, style="Subtitle.TLabel").grid(
            row=4, column=0, sticky="ew", pady=(10, 0)
        )

    def _connect_button(self, connection):
        return tk.Button(
            connection,
            text="连接",
            command=self.toggle_connection,
            background=ACCENT,
            foreground="#ffffff",
            activebackground=ACCENT_DARK,
            activeforeground="#ffffff",
            disabledforeground="#d9e6e4",
            borderwidth=0,
            highlightthickness=0,
            relief="flat",
            font=(self.ui_font, self.ui_size, "bold"),
            padx=34,
            pady=10,
        )

    def _platform_buttons(self, toolbar) -> None:
        pass

    def _can_test(self) -> bool:
        return True

    def _prepare_data_dir(self) -> None:
        self.paths.data_dir.mkdir(parents=True, exist_ok=True)

    def _load_store(self):
        return load_profile_store(self.paths.profiles, allow_missing=True)

    def _selected_server_id(self) -> str | None:
        selection = self.tree.selection()
        return selection[0] if selection else None

    def _refresh_profiles(self, *, select_id: str | None = None) -> None:
        previous = select_id or self._selected_server_id()
        try:
            store = self._load_store()
        except ProfileError as exc:
            messagebox.showerror("节点文件错误", str(exc), parent=self.root)
            return

        for item in self.tree.get_children():
            self.tree.delete(item)
        for server_id in sorted(store.servers):
            profile = store.servers[server_id]
            latency = self.latencies.get(server_id, "未测试")
            if latency is None:
                latency_text = "不可达"
            elif isinstance(latency, float):
                latency_text = f"{latency:.1f} ms"
            else:
                latency_text = str(latency)
            self.tree.insert(
                "",
                "end",
                iid=server_id,
                values=(
                    "当前" if server_id == store.active_server_id else "",
                    server_id,
                    f"{profile.server_host}:{profile.control_port}",
                    latency_text,
                ),
            )
        target = previous if previous in store.servers else store.active_server_id
        if target and self.tree.exists(target):
            self.tree.selection_set(target)
            self.tree.focus(target)
            self.tree.see(target)

        if store.active_server_id:
            profile = store.servers[store.active_server_id]
            self.active_title.configure(text=f"当前节点：{profile.server_id}")
            self.active_endpoint.configure(text=f"{profile.server_host}:{profile.control_port}")
        else:
            self.active_title.configure(text="当前节点：未设置")
            self.active_endpoint.configure(text="请先添加节点")
        profile_text = str(self.paths.profiles)
        if len(profile_text) > 68:
            profile_text = os.path.join("...", self.paths.profiles.parent.name, self.paths.profiles.name)
        self.footer_text.set(f"节点文件：{profile_text}    |    版本 {self.version}")
        self._update_controls()

    def _update_controls(self) -> None:
        selected = self._selected_server_id()
        state = "normal" if selected else "disabled"
        self.edit_button.configure(state=state)
        self.delete_button.configure(state=state)
        self.switch_button.configure(state=state)
        try:
            has_servers = bool(self._load_store().servers)
        except ProfileError:
            has_servers = False
        can_test = has_servers and not self.testing and self._can_test()
        self.speed_button.configure(state="normal" if can_test else "disabled")
        if self.connection_state == "disconnecting":
            self.connect_button.configure(state="disabled")
        else:
            self.connect_button.configure(state="normal" if has_servers else "disabled")

    def _suggested_id(self, store) -> str:
        if not store.servers:
            return "default"
        index = 2
        while f"node-{index}" in store.servers:
            index += 1
        return f"node-{index}"

    def add_node(self) -> None:
        try:
            store = self._load_store()
        except ProfileError as exc:
            messagebox.showerror("节点文件错误", str(exc), parent=self.root)
            return
        old_active = store.active_server_id
        was_running = self._is_running()
        dialog = ProfileDialog(
            self.root,
            default_tun=self.default_tun,
            edit_tun=self.edit_tun,
            existing=None,
            suggested_id=self._suggested_id(store),
            make_active=not store.servers,
        )
        self.root.wait_window(dialog)
        if dialog.result is None:
            return
        profile, make_active = dialog.result
        if profile.server_id in store.servers:
            messagebox.showerror("节点已存在", f"节点 ID 已存在：{profile.server_id}", parent=self.root)
            return
        try:
            self._prepare_data_dir()
            add_profile(self.paths.profiles, profile, make_active=make_active)
        except (OSError, ProfileError) as exc:
            messagebox.showerror("无法保存节点", str(exc), parent=self.root)
            return
        self.latencies.pop(profile.server_id, None)
        self._refresh_profiles(select_id=profile.server_id)
        if make_active and was_running and old_active != profile.server_id:
            self.pending_reconnect = True
            self._request_disconnect()

    def edit_node(self) -> None:
        server_id = self._selected_server_id()
        if not server_id:
            return
        try:
            store = self._load_store()
        except ProfileError as exc:
            messagebox.showerror("节点文件错误", str(exc), parent=self.root)
            return
        if self._is_running() and server_id == store.active_server_id:
            messagebox.showinfo("请先断开", "当前连接使用此节点，请先断开 VPN 再编辑。", parent=self.root)
            return
        old_active = store.active_server_id
        was_running = self._is_running()
        existing = store.servers[server_id]
        dialog = ProfileDialog(
            self.root,
            default_tun=self.default_tun,
            edit_tun=self.edit_tun,
            existing=existing,
            suggested_id=server_id,
            make_active=server_id == store.active_server_id,
        )
        self.root.wait_window(dialog)
        if dialog.result is None:
            return
        profile, make_active = dialog.result
        try:
            add_profile(
                self.paths.profiles,
                profile,
                replace=True,
                make_active=make_active,
            )
        except (OSError, ProfileError) as exc:
            messagebox.showerror("无法保存节点", str(exc), parent=self.root)
            return
        self.latencies.pop(server_id, None)
        self._refresh_profiles(select_id=server_id)
        if make_active and was_running and old_active != server_id:
            self.pending_reconnect = True
            self._request_disconnect()

    def delete_node(self) -> None:
        server_id = self._selected_server_id()
        if not server_id:
            return
        try:
            store = self._load_store()
        except ProfileError as exc:
            messagebox.showerror("节点文件错误", str(exc), parent=self.root)
            return
        if self._is_running() and server_id == store.active_server_id:
            messagebox.showinfo("请先断开", "当前连接使用此节点，请先断开 VPN 再删除。", parent=self.root)
            return
        if not messagebox.askyesno("删除节点", f"确定删除节点 {server_id}？", parent=self.root):
            return
        try:
            remove_profile(self.paths.profiles, server_id)
        except (OSError, ProfileError) as exc:
            messagebox.showerror("无法删除节点", str(exc), parent=self.root)
            return
        self.latencies.pop(server_id, None)
        self._refresh_profiles()

    def switch_node(self) -> None:
        server_id = self._selected_server_id()
        if not server_id:
            return
        try:
            store = self._load_store()
        except ProfileError as exc:
            messagebox.showerror("节点文件错误", str(exc), parent=self.root)
            return
        if server_id == store.active_server_id:
            return
        try:
            select_profile(self.paths.profiles, server_id)
        except (OSError, ProfileError) as exc:
            messagebox.showerror("无法切换节点", str(exc), parent=self.root)
            return
        self._refresh_profiles(select_id=server_id)
        if self._is_running():
            self.pending_reconnect = True
            self._request_disconnect()
        else:
            self.status_label.configure(text=f"已切换到 {server_id}", foreground=ACCENT)

    def test_all_latency(self) -> None:
        if self.testing or not self._can_test():
            return
        try:
            profiles = list(self._load_store().servers.values())
        except ProfileError as exc:
            messagebox.showerror("节点文件错误", str(exc), parent=self.root)
            return
        if not profiles:
            return
        self.testing = True
        for profile in profiles:
            self.latencies[profile.server_id] = "测试中..."
        self._refresh_profiles()
        self.speed_button.configure(state="disabled")
        self.status_label.configure(text="正在测试控制端口延迟...", foreground=WARNING)

        def work() -> dict[str, float | None]:
            workers = min(8, len(profiles))
            results: dict[str, float | None] = {}
            with ThreadPoolExecutor(max_workers=workers) as pool:
                futures = {
                    pool.submit(
                        probe_latency_ms,
                        profile.server_host,
                        profile.control_port,
                        2.0,
                    ): profile.server_id
                    for profile in profiles
                }
                for future in as_completed(futures):
                    results[futures[future]] = future.result()
            return results

        def finish(results: dict[str, float | None]) -> None:
            self.testing = False
            self.latencies.update(results)
            self._refresh_profiles()
            self._refresh_process_state()

        def runner() -> None:
            results = work()
            try:
                self.root.after(0, finish, results)
            except (tk.TclError, RuntimeError):
                pass

        threading.Thread(target=runner, name="pyvpn-latency", daemon=True).start()
