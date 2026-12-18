"""Unprivileged side of a single macOS desktop connection."""

from __future__ import annotations

import asyncio
import ctypes
import queue
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

from .framing import read_frame, write_frame
from .profiles import ServerProfile


AUTHORIZE = """
on run argv
    set helperPath to quoted form of (item 1 of argv)
    set socketPath to quoted form of (item 2 of argv)
    set launchCmd to "cd / && exec /usr/bin/env -i PATH=/usr/bin:/bin:/usr/sbin:/sbin HOME=/var/root LC_ALL=en_US.UTF-8 " & helperPath & " --tunnel-worker " & socketPath
    with timeout of 31536000 seconds
        do shell script launchCmd with administrator privileges
    end timeout
end run
"""


def _launch(socket_path: str) -> subprocess.Popen:
    if sys.platform != "darwin" or not getattr(sys, "frozen", False):
        raise RuntimeError("请使用打包好的 pyvpn.app 连接。")
    return subprocess.Popen(
        ["/usr/bin/osascript", "-e", AUTHORIZE, sys.executable, socket_path],
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
    )


def _is_root_peer(peer: socket.socket) -> bool:
    uid, gid = ctypes.c_uint(), ctypes.c_uint()
    getpeereid = ctypes.CDLL(None, use_errno=True).getpeereid
    if getpeereid(peer.fileno(), ctypes.byref(uid), ctypes.byref(gid)) != 0:
        raise OSError(ctypes.get_errno(), "getpeereid failed")
    return uid.value == 0


class MacSession(threading.Thread):
    def __init__(self, profile: ServerProfile):
        super().__init__(daemon=True, name="pyvpn-macos-session")
        self.profile = profile
        self.events: queue.SimpleQueue[tuple[str, str]] = queue.SimpleQueue()
        self.stop = threading.Event()

    def run(self) -> None:
        try:
            with tempfile.TemporaryDirectory(prefix="pyvpn-", dir="/tmp") as directory:
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
                    path = str(Path(directory) / "session")
                    listener.bind(path)
                    listener.listen(1)
                    listener.settimeout(0.2)
                    self._authorize(listener, path)
        except Exception as exc:
            self.events.put(("error", f"连接进程异常 ({type(exc).__name__})，请重新打开 pyvpn.app。"))
        finally:
            self.events.put(("done", ""))

    def _authorize(self, listener: socket.socket, path: str) -> None:
        process = _launch(path)
        try:
            deadline = time.monotonic() + 120
            while not self.stop.is_set():
                if process.poll() is not None:
                    if process.stderr and b"(-128)" in process.stderr.read():
                        self.events.put(("cancelled", ""))
                    else:
                        self.events.put(("error", "无法启动隧道，请确认已允许管理员授权。"))
                    return
                if time.monotonic() > deadline:
                    self.events.put(("error", "等待管理员授权超时。"))
                    return
                try:
                    peer, _ = listener.accept()
                except TimeoutError:
                    continue
                with peer:
                    if not _is_root_peer(peer):
                        continue
                    listener.close()
                    if not self.stop.is_set():
                        asyncio.run(self._exchange(peer))
                    return
        finally:
            try:
                process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                process.terminate()
                process.wait(timeout=5)
            finally:
                if process.stderr:
                    process.stderr.close()

    async def _exchange(self, peer: socket.socket) -> None:
        reader, writer = await asyncio.open_unix_connection(sock=peer)

        async def send_stop() -> None:
            while not self.stop.is_set():
                await asyncio.sleep(0.1)
            writer.write(b"S")
            await writer.drain()

        stopper = asyncio.create_task(send_stop())
        try:
            await write_frame(writer, self.profile.to_dict())
            while True:
                event = await read_frame(reader)
                state = event["state"]
                self.events.put((state, event.get("detail", "")))
                if state in ("stopped", "error"):
                    return
        finally:
            stopper.cancel()
            await asyncio.gather(stopper, return_exceptions=True)
            writer.close()
            await writer.wait_closed()
