"""Short-lived, non-GUI macOS tunnel worker. One authorization per connection."""

from __future__ import annotations

import asyncio
import ipaddress
import os
import sys
import uuid
from pathlib import Path

from .client import CLI_RECONNECT_DELAYS, ClientConfig, VpnClient
from .errors import AuthenticationError, PlatformError, ProtocolError, TunnelUnavailableError
from .framing import encode_frame, read_frame, write_frame
from .profiles import ServerProfile
from .routes import MacDnsManager
from .system import require_macos_root


STATE_DIR = Path("/var/run/pyvpn-desktop")


def _config(profile: ServerProfile) -> ClientConfig:
    return ClientConfig(
        server_host=profile.server_host,
        control_port=profile.control_port,
        token=profile.token,
        cert_fingerprint=profile.cert_fingerprint,
        client_id=str(uuid.uuid4()),
        tun_name="auto",
        mtu=profile.mtu,
        manage_dns=not profile.no_dns,
        bypass_ips=[str(ipaddress.IPv4Address(ip)) for ip in profile.bypass_ips],
        stop_file=None,
        dns_state_file=str(STATE_DIR / "dns.json"),
    )


def _reason(exc: Exception) -> str:
    # Never forward arbitrary server responses, command output or credentials to logs.
    if isinstance(exc, AuthenticationError):
        if "certificate fingerprint mismatch" in str(exc):
            return "证书指纹不匹配，请核对服务器 SHA-256。"
        return "认证失败，请核对节点和共享 Token。"
    if isinstance(exc, ProtocolError):
        return "服务器协议不匹配，请检查控制端口和服务端版本。"
    if isinstance(exc, PlatformError) or isinstance(exc.__cause__, PlatformError):
        return "无法配置隧道、路由或 DNS，请检查网络并退出其他 VPN。"
    if isinstance(exc, TunnelUnavailableError):
        if "server is full" in str(exc):
            return "服务器连接数已满"
        if "UDP" in str(exc):
            return "UDP 隧道无响应"
    return f"连接中断 ({type(exc).__name__})"


async def _run_client(config: ClientConfig, writer: asyncio.StreamWriter) -> None:
    failures = 0

    def ready() -> None:
        nonlocal failures
        failures = 0
        writer.write(encode_frame({"state": "connected"}))

    while True:
        await write_frame(writer, {"state": "connecting"})
        try:
            await VpnClient(config, on_ready=ready).run()
            return
        except (TunnelUnavailableError, OSError, EOFError, TimeoutError) as exc:
            delay = CLI_RECONNECT_DELAYS[min(failures, len(CLI_RECONNECT_DELAYS) - 1)]
            failures += 1
            await write_frame(writer, {
                "state": "reconnecting", "detail": f"{_reason(exc)}，{delay} 秒后重试",
            })
            await asyncio.sleep(delay)


async def _session(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    message = await asyncio.wait_for(read_frame(reader), timeout=10)
    profile = ServerProfile.from_dict("current", message)
    config = _config(profile)
    # EOF (including a crashed GUI) is a stop request, even during retry backoff.
    stop = asyncio.create_task(reader.read(1))
    client = asyncio.create_task(_run_client(config, writer))
    try:
        await asyncio.wait((stop, client), return_when=asyncio.FIRST_COMPLETED)
    finally:
        stop.cancel()
        client.cancel()
        results = await asyncio.gather(stop, client, return_exceptions=True)
        if isinstance(results[1], Exception):
            raise results[1]


async def _worker(socket_path: str) -> None:
    import fcntl

    reader, writer = await asyncio.open_unix_connection(socket_path)
    try:
        STATE_DIR.mkdir(mode=0o700, exist_ok=True)
        info = STATE_DIR.lstat()
        if STATE_DIR.is_symlink() or info.st_uid != 0 or info.st_mode & 0o077:
            raise PlatformError("invalid worker state directory")
        with (STATE_DIR / "client.lock").open("a") as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                await write_frame(writer, {"state": "error", "detail": "这台 Mac 已有 pyvpn 连接。"})
                return
            backup = STATE_DIR / "dns.json"
            if backup.exists():
                MacDnsManager("", "", state_path=backup).cleanup()
            await _session(reader, writer)
        await write_frame(writer, {"state": "stopped"})
    except Exception as exc:
        if not writer.is_closing():
            await write_frame(writer, {"state": "error", "detail": _reason(exc)})
    finally:
        writer.close()
        await writer.wait_closed()


def main(socket_path: str) -> int:
    require_macos_root()
    os.umask(0o077)
    os.environ["PATH"] = "/usr/bin:/bin:/usr/sbin:/sbin"
    with open(os.devnull, "w") as sink:
        sys.stdout = sys.stderr = sink
        asyncio.run(_worker(socket_path))
    return 0
