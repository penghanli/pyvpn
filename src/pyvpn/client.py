"""pyvpn client runtime."""

from __future__ import annotations

import argparse
import asyncio
import ipaddress
import os
import platform
import signal
import ssl
import sys
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from .auth import certificate_fingerprint, normalize_fingerprint, token_identifier
from .constants import (
    CONTROL_VERSION,
    DEFAULT_MTU,
    PACKET_TYPE_DATA,
    PACKET_TYPE_DISCONNECT,
    PACKET_TYPE_KEEPALIVE,
    UDP_CONTINUITY,
)
from .crypto import SessionKeys, TunnelCipher
from .errors import (
    AuthenticationError,
    PlatformError,
    PowerShellTimeoutError,
    ProtocolError,
    TunnelUnavailableError,
)
from .framing import read_frame, write_frame
from .ingress import OrderedTunWriter
from .ip import ipv4_length
from .packet import parse_header, seal_packet
from .profiles import ProfileError, selected_profile
from .replay import ReplayWindow
from .routes import LinuxClientNetwork, MacClientNetwork, resolve_ipv4
from .routes import WindowsClientNetwork
from .system import require_linux_root, require_macos_root, require_windows_admin
from .tun import TunDevice, create_tun
from .udp import create_udp_endpoint


CONTROL_CONNECT_TIMEOUT = 12.0
CONTROL_ACCEPT_TIMEOUT = 10.0
UDP_PROBE_TIMEOUT = 8.0
UDP_PROBE_INTERVAL = 1.0
UDP_KEEPALIVE_INTERVAL = 10.0
UDP_STALE_TIMEOUT = 40.0
CONTROL_LOSS_PROBE_TIMEOUT = 4.0
WINDOWS_ROUTE_CHECK_INTERVAL = 10.0
WINDOWS_ROUTE_FAILURE_LIMIT = 2
WINDOWS_ROUTE_REPAIR_LIMIT = 3
WINDOWS_UDP_INTERVAL = 4.0
WINDOWS_UDP_QUIET = 8.0
WINDOWS_UDP_PROBE_TIMEOUT = 3.0
WINDOWS_UDP_REBIND_TIMEOUT = 6.0
WINDOWS_GUARD_CHECK_INTERVAL = 30.0
WINDOWS_HEARTBEAT_INTERVAL = 10.0
WINDOWS_HEARTBEAT_TIMEOUT = 8.0
WINDOWS_HEARTBEAT_GRACE = 22.0
WINDOWS_REAUTH_ATTEMPT_TIMEOUT = 5.0
WINDOWS_REAUTH_DELAYS = (0.5, 1.5)
WINDOWS_REAUTH_LONG_DELAY = 5.0
WINDOWS_REAUTH_BURST_WINDOW = 20.0
WINDOWS_REAUTH_BURST_LIMIT = 3
CLI_RECONNECT_DELAYS = (1, 2, 4, 8, 15, 30)


def _resolve_control_ip(host: str, fallback: str | None, *, pinned: bool = False) -> str:
    if pinned:
        if not fallback:
            raise PlatformError("guarded reconnect requires a pinned server IPv4")
        return str(ipaddress.IPv4Address(fallback))
    try:
        return resolve_ipv4(host)
    except OSError:
        if fallback is None:
            raise
        return fallback


@dataclass
class ClientConfig:
    server_host: str
    control_port: int
    token: str
    cert_fingerprint: str
    client_id: str
    tun_name: str
    mtu: int
    manage_dns: bool
    bypass_ips: list[str]
    stop_file: str | None
    dns_state_file: str | None = None
    ready_file: str | None = None
    server_ip_override: str | None = None
    guard_data_dir: str | None = None


@dataclass
class ClientSession:
    session_id: int
    client_vip: str
    server_vip: str
    dns: str
    udp_host: str
    udp_port: int
    keys: SessionKeys
    c2s_cipher: TunnelCipher
    s2c_cipher: TunnelCipher
    replay: ReplayWindow = field(default_factory=ReplayWindow)
    tx_seq: int = 0
    udp_continuity: bool = False
    packed_vip: bytes = field(init=False)

    def __post_init__(self) -> None:
        self.packed_vip = ipaddress.IPv4Address(self.client_vip).packed

    def next_seq(self) -> int:
        self.tx_seq += 1
        return self.tx_seq


class ClientUdpProtocol(asyncio.DatagramProtocol):
    def __init__(self, client: "VpnClient"):
        self.client = client
        self.transport = None

    def connection_made(self, transport) -> None:
        self.transport = transport

    def datagram_received(self, data: bytes, addr) -> None:
        # A late reply on the previous socket cannot confirm a replacement path.
        if self.transport is self.client.udp_transport:
            self.client.handle_udp_datagram(data, addr)

    def error_received(self, exc: Exception) -> None:
        if self.transport is self.client.udp_transport:
            self.client._report_udp_error(exc)

    def connection_lost(self, exc: Exception | None) -> None:
        if self.transport is self.client.udp_transport:
            self.client.udp_transport = None
            self.client._udp_wake.set()


async def _run_until_first(*coroutines) -> None:
    tasks = [asyncio.create_task(coro) for coro in coroutines]
    try:
        done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for task in done:
            task.result()
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


class VpnClient:
    def __init__(self, config: ClientConfig, *, on_ready: Callable[[], None] | None = None):
        self.config = config
        self.on_ready = on_ready
        self.tun: TunDevice | None = None
        self.tun_writer: OrderedTunWriter | None = None
        self.network: LinuxClientNetwork | MacClientNetwork | WindowsClientNetwork | None = None
        self.udp_transport: asyncio.DatagramTransport | None = None
        self.session: ClientSession | None = None
        self.server_udp_addr: tuple[str, int] | None = None
        self._stop = asyncio.Event()
        self._udp_received = asyncio.Event()
        self._udp_wake = asyncio.Event()
        self._last_udp_received: float | None = None
        self._last_udp_error = -float("inf")
        self._check_routes = asyncio.Event()
        self._control_writer: asyncio.StreamWriter | None = None

    async def run(self) -> None:
        self._clear_ready_file()
        current_platform = platform.system()
        if current_platform == "Linux":
            require_linux_root()
        elif current_platform == "Windows":
            require_windows_admin()
        elif current_platform == "Darwin":
            require_macos_root()
        else:
            create_tun(self.config.tun_name, self.config.mtu)
            return
        self._install_signal_handlers()

        print(
            f"connecting to {self.config.server_host}:{self.config.control_port}",
            flush=True,
        )
        guarded = current_platform == "Windows" and bool(self.config.guard_data_dir)
        server_ip = _resolve_control_ip(
            self.config.server_host, self.config.server_ip_override, pinned=guarded
        )
        print(f"resolved server IPv4: {server_ip}", flush=True)
        try:
            reader, self.session = await self._authenticate(server_ip)
            if current_platform == "Windows" and self.config.guard_data_dir:
                from .windows_guard import WindowsPublicGuard

                await asyncio.to_thread(
                    WindowsPublicGuard(Path(self.config.guard_data_dir)).enable,
                    [server_ip, self.session.udp_host],
                    self.session.client_vip,
                )
            print(
                "control session accepted: "
                f"client_vip={self.session.client_vip} "
                f"server_vip={self.session.server_vip} "
                f"udp={self.session.udp_host}:{self.session.udp_port}",
                flush=True,
            )

            self.tun = create_tun(self.config.tun_name, self.config.mtu)
            try:
                self.tun.configure_client(self.session.client_vip, self.session.server_vip)
            except PlatformError as exc:
                raise TunnelUnavailableError(
                    f"{current_platform} tunnel setup failed: {exc}"
                ) from exc
            print(f"TUN interface ready: {self.tun.name}", flush=True)

            if current_platform == "Linux":
                network_cls = LinuxClientNetwork
            elif current_platform == "Windows":
                network_cls = WindowsClientNetwork
            else:
                network_cls = MacClientNetwork
            network_kwargs = {
                "tun_name": self.tun.name,
                "server_ips": [server_ip, self.session.udp_host, *self.config.bypass_ips],
                "gateway": self.session.server_vip,
                "dns": self.session.dns,
                "manage_dns": self.config.manage_dns,
            }
            if current_platform == "Darwin" and self.config.dns_state_file:
                network_kwargs["dns_state_path"] = Path(self.config.dns_state_file)
            self.network = network_cls(**network_kwargs)
            try:
                self.network.setup()
            except PlatformError as exc:
                raise TunnelUnavailableError(
                    f"{current_platform} network setup failed: {exc}"
                ) from exc
            print("client routes and DNS configured", flush=True)

            self.tun_writer = OrderedTunWriter(self.tun, "client")
            await self._replace_udp_endpoint()
            self.server_udp_addr = (self.session.udp_host, self.session.udp_port)
            await self._await_udp_ready()
            self._mark_ready()
            print("VPN tunnel is running", flush=True)

            tasks = [
                self.tun_to_udp_loop(),
                self.tun_writer.run(),
                self.stop_file_loop(),
                self._stop.wait(),
            ]
            if isinstance(self.network, WindowsClientNetwork):
                tasks.extend((self.windows_route_health_loop(), self._windows_link(reader, server_ip)))
                if guarded:
                    tasks.append(self._watch_windows_guard(server_ip))
            else:
                tasks.extend((
                    self._watch_control(reader),
                    self.udp_keepalive_loop(),
                ))
            await _run_until_first(*tasks)
        finally:
            self._clear_ready_file()
            try:
                await self._close_control()
            finally:
                await self.cleanup()

    async def _authenticate(self, server_ip: str) -> tuple[asyncio.StreamReader, ClientSession]:
        try:
            reader, self._control_writer = await asyncio.wait_for(
                self._open_control(server_ip), timeout=CONTROL_CONNECT_TIMEOUT
            )
        except asyncio.TimeoutError as exc:
            raise TunnelUnavailableError("control connection timed out") from exc
        await self._send_hello(self._control_writer)
        accept = await asyncio.wait_for(read_frame(reader), timeout=CONTROL_ACCEPT_TIMEOUT)
        if accept.get("type") == "error":
            message = str(accept.get("message", "server rejected client"))
            if message == "authentication failed":
                message = (
                    "authentication failed: server rejected the shared token "
                    f"(client token_id={token_identifier(self.config.token)})"
                )
            elif message.startswith("server is full:"):
                raise TunnelUnavailableError(message)
            raise AuthenticationError(message)
        return reader, self._parse_accept(accept, server_ip=server_ip)

    async def _close_control(self) -> None:
        writer, self._control_writer = self._control_writer, None
        if self.session is not None and self.session.udp_continuity:
            # The TCP socket may already be half closed. A lost final datagram
            # is covered by the normal disconnect frame or the server idle timer.
            try:
                self._send_udp(PACKET_TYPE_DISCONNECT, b"")
            except OSError:
                pass
        if writer is None:
            return
        try:
            await asyncio.wait_for(write_frame(writer, {"type": "disconnect"}), timeout=2)
        except Exception:  # noqa: BLE001
            pass
        finally:
            writer.close()
        try:
            await asyncio.wait_for(writer.wait_closed(), timeout=5)
        except (ConnectionError, OSError, ssl.SSLError, TimeoutError, EOFError):
            pass

    def _abort_control(self) -> None:
        writer, self._control_writer = self._control_writer, None
        if writer is not None:
            writer.transport.abort()

    def _mark_ready(self) -> None:
        self._write_ready_file()
        if self.on_ready:
            self.on_ready()

    async def _replace_udp_endpoint(self) -> None:
        previous = self.udp_transport
        self.udp_transport, _ = await create_udp_endpoint(
            lambda: ClientUdpProtocol(self), ("0.0.0.0", 0)
        )
        self._udp_wake.clear()
        if previous is not None:
            previous.close()

    async def _probe_udp(self, timeout: float) -> bool:
        self._udp_received.clear()
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout
        while not self._udp_received.is_set():
            remaining = deadline - loop.time()
            if remaining <= 0:
                break
            self._send_udp(PACKET_TYPE_KEEPALIVE, b"")
            try:
                await asyncio.wait_for(
                    self._udp_received.wait(), timeout=min(UDP_PROBE_INTERVAL, remaining)
                )
            except asyncio.TimeoutError:
                pass
        return self._udp_received.is_set()

    async def _await_udp_ready(self) -> None:
        if not await self._probe_udp(UDP_PROBE_TIMEOUT):
            raise TunnelUnavailableError(
                "UDP tunnel did not respond; check outbound UDP to "
                f"{self.server_udp_addr[0]}:{self.server_udp_addr[1]}"
            )
        print("encrypted UDP path confirmed", flush=True)

    def _check_udp_health(self, now: float) -> None:
        if self._last_udp_received is not None and now - self._last_udp_received > UDP_STALE_TIMEOUT:
            raise TunnelUnavailableError("UDP tunnel stopped responding; reconnecting")

    async def _watch_control(self, reader: asyncio.StreamReader, *, windows: bool = False) -> None:
        heartbeat = self._windows_heartbeat if windows else self.control_heartbeat_loop
        try:
            await heartbeat(reader, self._control_writer)
        except (OSError, EOFError, asyncio.TimeoutError) as exc:
            if self.session is None or not self.session.udp_continuity or self._last_udp_received is None:
                raise
            self._abort_control()
            if windows:
                # One owner for probing and rebinding, even when TCP and UDP
                # both disappear during a Wi-Fi handover.
                self._udp_wake.set()
            elif not await self._probe_udp(CONTROL_LOSS_PROBE_TIMEOUT):
                raise TunnelUnavailableError("control lost and UDP unresponsive") from exc
            self._recovery_log(
                f"control lost ({type(exc).__name__}); retaining session under UDP monitoring"
            )
            # Do not complete the first-task-wins group. The independent UDP
            # monitor can still trigger socket repair or fresh authentication.
            await self._stop.wait()

    async def _windows_link(self, reader: asyncio.StreamReader, server_ip: str) -> None:
        recoveries: list[float] = []
        loop = asyncio.get_running_loop()
        while True:
            try:
                await _run_until_first(
                    self._watch_control(reader, windows=True),
                    self._windows_udp_watch(),
                )
                return
            except (TunnelUnavailableError, OSError, EOFError, asyncio.TimeoutError) as exc:
                self._clear_ready_file()
                # Do not wait for TLS shutdown on a failed link.
                self._abort_control()
                if not self.config.guard_data_dir:
                    raise
                started = loop.time()
                recoveries = [t for t in recoveries if started - t < WINDOWS_REAUTH_BURST_WINDOW]
                if len(recoveries) >= WINDOWS_REAUTH_BURST_LIMIT:
                    raise TunnelUnavailableError(
                        "repeated Windows link failures; rebuilding tunnel"
                    ) from exc
                last_rx = self._last_udp_received
                age = "unknown" if last_rx is None else f"{started - last_rx:.1f}s"
                self._recovery_log(
                    f"connection interrupted: {type(exc).__name__}: {exc}; "
                    f"last authenticated UDP reply age={age}; trying in-place Windows reconnect",
                    error=True,
                )
            reader = await self._reauthenticate_windows(server_ip)
            recoveries.append(loop.time())
            self._recovery_log(
                f"Windows tunnel recovered without reopening Wintun in {loop.time() - started:.2f}s"
            )

    async def _retry_windows_control(
        self, server_ip: str
    ) -> tuple[asyncio.StreamReader, ClientSession]:
        # Give each socket a deadline. A stalled handshake must not use up all retries.
        attempt = 1
        while True:
            try:
                return await asyncio.wait_for(
                    self._authenticate(server_ip), timeout=WINDOWS_REAUTH_ATTEMPT_TIMEOUT
                )
            except (OSError, EOFError, asyncio.TimeoutError, TunnelUnavailableError) as exc:
                self._abort_control()
                self._recovery_log(
                    f"Windows control reconnect attempt {attempt} failed: {type(exc).__name__}",
                    error=True,
                )
                if attempt <= len(WINDOWS_REAUTH_DELAYS):
                    delay = WINDOWS_REAUTH_DELAYS[attempt - 1]
                elif self.config.guard_data_dir:
                    # During a long outage keep Wintun and the firewall in place.
                    # Stop, route failure and guard checks run independently.
                    delay = WINDOWS_REAUTH_LONG_DELAY
                else:
                    raise TunnelUnavailableError(
                        f"Windows control reconnect exhausted after {attempt} attempts; rebuilding tunnel"
                    ) from exc
                await asyncio.sleep(delay)
                attempt += 1

    async def _reauthenticate_windows(self, server_ip: str) -> asyncio.StreamReader:
        from .windows_guard import WindowsPublicGuard

        previous = self.session
        self.server_udp_addr = None
        self._check_routes.set()
        reader, session = await self._retry_windows_control(server_ip)
        if (
            session.client_vip != previous.client_vip
            or session.server_vip != previous.server_vip
            or session.udp_host != previous.udp_host
            or session.udp_port != previous.udp_port
            or session.dns != previous.dns
        ):
            raise TunnelUnavailableError("server network settings changed; rebuilding tunnel")
        guard = WindowsPublicGuard(Path(self.config.guard_data_dir))
        if not await asyncio.to_thread(guard.active):
            raise PlatformError("public guard is inactive; rebuilding tunnel")

        # Only the adapter and routes survive reauthentication. Use the fresh
        # session's keys, sequence and replay window and require a new UDP reply.
        self.session = session
        self._last_udp_received = None
        self.server_udp_addr = (session.udp_host, session.udp_port)
        if self.udp_transport is None or not await self._probe_udp(WINDOWS_UDP_PROBE_TIMEOUT):
            self._recovery_log(
                "Windows control restored but UDP silent; refreshing local socket", error=True
            )
            await self._replace_udp_endpoint()
            await self._await_udp_ready()
        self._mark_ready()
        return reader

    async def _windows_heartbeat(self, reader, writer) -> None:
        while True:
            # Start reading during the idle interval so TCP EOF wakes us immediately.
            response = asyncio.create_task(read_frame(reader))
            try:
                done, _ = await asyncio.wait([response], timeout=WINDOWS_HEARTBEAT_INTERVAL)
                if not done:
                    await asyncio.wait_for(
                        write_frame(writer, {"type": "heartbeat"}), timeout=WINDOWS_HEARTBEAT_TIMEOUT
                    )
                    done, _ = await asyncio.wait([response], timeout=WINDOWS_HEARTBEAT_TIMEOUT)
                if not done:
                    # Keep the same partially read frame. The UDP monitor independently
                    # bounds outages when the data path is also silent.
                    self._recovery_log("Windows heartbeat delayed; keeping the tunnel open")
                    await asyncio.wait_for(response, timeout=WINDOWS_HEARTBEAT_GRACE)
                    self._recovery_log("Windows heartbeat recovered")
                self._validate_heartbeat(response.result())
            finally:
                response.cancel()
                await asyncio.gather(response, return_exceptions=True)

    async def _windows_udp_watch(self) -> None:
        loop = asyncio.get_running_loop()
        while True:
            try:
                await asyncio.wait_for(self._udp_wake.wait(), timeout=WINDOWS_UDP_INTERVAL)
                self._udp_wake.clear()
            except asyncio.TimeoutError:
                last_rx = self._last_udp_received
                if last_rx is not None and loop.time() - last_rx < WINDOWS_UDP_QUIET:
                    self._send_udp(PACKET_TYPE_KEEPALIVE, b"")
                    continue
            if self.udp_transport is not None:
                self._check_routes.set()
                if await self._probe_udp(WINDOWS_UDP_PROBE_TIMEOUT):
                    continue
            self._clear_ready_file()
            self._recovery_log(
                "connection interrupted: refreshing local UDP socket in the same session", error=True
            )
            # Never reset the send sequence or replay window on a socket change.
            await self._replace_udp_endpoint()
            if not await self._probe_udp(WINDOWS_UDP_REBIND_TIMEOUT):
                raise TunnelUnavailableError("Windows UDP path did not recover after socket refresh")
            self._write_ready_file()
            self._recovery_log("Windows UDP path recovered without reconnecting")

    async def _watch_windows_guard(self, server_ip: str) -> None:
        from .windows_guard import WindowsPublicGuard

        guard = WindowsPublicGuard(Path(self.config.guard_data_dir))
        while True:
            await asyncio.sleep(WINDOWS_GUARD_CHECK_INTERVAL)
            try:
                active = await asyncio.to_thread(guard.active)
            except (OSError, PlatformError) as exc:
                self._recovery_log(f"guard check inconclusive: {exc}", error=True)
                continue
            if active:
                continue
            self._recovery_log("public guard missing or inactive; restoring rules", error=True)
            # A failed repair must not tear down a still-working protected route.
            repair = asyncio.create_task(asyncio.to_thread(
                guard.enable, [server_ip, self.session.udp_host], self.session.client_vip
            ))
            try:
                await asyncio.shield(repair)
            except (OSError, PlatformError) as exc:
                self._recovery_log(f"public guard repair failed: {exc}", error=True)
            finally:
                await asyncio.gather(repair, return_exceptions=True)

    @staticmethod
    def _recovery_log(message: str, *, error: bool = False) -> None:
        stamp = time.strftime("%Y-%m-%dT%H:%M:%S%z")
        print(f"[{stamp}] {message}", file=sys.stderr if error else sys.stdout, flush=True)

    def _write_ready_file(self) -> None:
        if not self.config.ready_file:
            return
        ready_path = Path(self.config.ready_file)
        ready_path.parent.mkdir(parents=True, exist_ok=True)
        ready_path.write_text("ready\n", encoding="ascii")

    def _clear_ready_file(self) -> None:
        if not self.config.ready_file:
            return
        try:
            Path(self.config.ready_file).unlink()
        except OSError:
            pass

    def _install_signal_handlers(self) -> None:
        loop = asyncio.get_running_loop()
        for signame in ("SIGINT", "SIGTERM"):
            sig = getattr(signal, signame, None)
            if sig is None:
                continue
            try:
                loop.add_signal_handler(sig, self._stop.set)
            except NotImplementedError:
                signal.signal(sig, lambda _signum, _frame: self._stop.set())

    async def _open_control(self, server_ip: str):
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        reader, writer = await asyncio.open_connection(
            server_ip,
            self.config.control_port,
            ssl=context,
            server_hostname=None,
        )
        ssl_object = writer.get_extra_info("ssl_object")
        cert_der = ssl_object.getpeercert(binary_form=True)
        expected = normalize_fingerprint(self.config.cert_fingerprint)
        actual = normalize_fingerprint(certificate_fingerprint(cert_der))
        if actual != expected:
            writer.transport.abort()
            raise AuthenticationError(f"server certificate fingerprint mismatch: {actual}")
        return reader, writer

    async def _send_hello(self, writer) -> None:
        await write_frame(
            writer,
            {
                "type": "hello",
                "version": CONTROL_VERSION,
                "token": self.config.token,
                "client_id": self.config.client_id,
                "mtu": self.config.mtu,
                "capabilities": ["ipv4", "dns", "chacha20-poly1305", UDP_CONTINUITY],
            },
        )

    def _parse_accept(self, message: dict[str, object], *, server_ip: str | None = None) -> ClientSession:
        if message.get("type") != "accept" or message.get("version") != CONTROL_VERSION:
            raise ProtocolError("server did not send an accept frame")
        crypto = message.get("crypto")
        endpoint = message.get("udp_endpoint")
        dns_values = message.get("dns")
        if not isinstance(crypto, dict) or not isinstance(endpoint, dict):
            raise ProtocolError("invalid accept frame")
        if not isinstance(dns_values, list) or not dns_values:
            raise ProtocolError("accept frame did not include DNS")
        udp_host = str(endpoint.get("host") or self.config.server_host)
        if udp_host in {"0.0.0.0", "::"}:
            udp_host = self.config.server_host
        keys = SessionKeys.from_json(crypto)
        client_vip = str(message["client_vip"]).split("/", 1)[0]
        udp_ip = str(endpoint.get("ipv4") or "")
        if udp_host == self.config.server_host and (server_ip or self.config.server_ip_override):
            udp_ip = server_ip or self.config.server_ip_override
        elif udp_ip and self.config.guard_data_dir:
            try:
                udp_ip = str(ipaddress.IPv4Address(udp_ip))
            except ipaddress.AddressValueError as exc:
                raise ProtocolError("server sent an invalid UDP IPv4 address") from exc
        else:
            udp_ip = resolve_ipv4(udp_host)
        return ClientSession(
            session_id=int(message["session_id"]),
            client_vip=client_vip,
            server_vip=str(message["server_vip"]),
            dns=str(dns_values[0]),
            udp_host=udp_ip,
            udp_port=int(endpoint["port"]),
            keys=keys,
            c2s_cipher=TunnelCipher(keys.c2s),
            s2c_cipher=TunnelCipher(keys.s2c),
            udp_continuity=message.get("udp_continuity") is True,
        )

    async def tun_to_udp_loop(self) -> None:
        if self.tun is None:
            return
        processed = 0
        while True:
            for packet in await self.tun.read_batch():
                processed += 1
                if processed == 64:
                    processed = 0
                    await asyncio.sleep(0)
                try:
                    length = ipv4_length(packet)
                except ProtocolError:
                    continue
                if packet[12:16] != self.session.packed_vip:
                    continue
                self._send_udp(PACKET_TYPE_DATA, packet[:length])

    async def windows_route_health_loop(self) -> None:
        if not isinstance(self.network, WindowsClientNetwork):
            return
        failures = repairs = 0
        while True:
            delay = WINDOWS_ROUTE_CHECK_INTERVAL
            try:
                await asyncio.to_thread(self.network.verify)
            except PowerShellTimeoutError as exc:
                # A slow CIM provider says nothing about the route. The independent
                # UDP monitor still detects traffic loss and can request a recheck.
                self._recovery_log(f"Windows route check inconclusive: {exc}; will recheck")
            except PlatformError as exc:
                failures += 1
                delay = min(delay, 2.0 * failures)
                if failures < WINDOWS_ROUTE_FAILURE_LIMIT:
                    self._recovery_log(f"Windows route check failed; checking again: {exc}")
                elif repairs >= WINDOWS_ROUTE_REPAIR_LIMIT:
                    raise TunnelUnavailableError(f"Windows route or DNS changed: {exc}") from exc
                else:
                    repairs += 1
                    try:
                        # Cancellation cannot stop a running PowerShell command.
                        # Finish the mutation before cleanup removes these routes.
                        repair = asyncio.create_task(asyncio.to_thread(self.network.repair))
                        try:
                            await asyncio.shield(repair)
                        finally:
                            await asyncio.gather(repair, return_exceptions=True)
                    except PlatformError as repair_exc:
                        if repairs >= WINDOWS_ROUTE_REPAIR_LIMIT:
                            raise TunnelUnavailableError(
                                f"Windows route or DNS changed: {repair_exc}"
                            ) from repair_exc
                        self._recovery_log(f"Windows route repair {repairs} failed; retrying in place")
                    else:
                        # Verify immediately, with the same timeout handling as a normal check.
                        continue
            else:
                if repairs:
                    self._recovery_log("Windows route and DNS verified after repair")
                    self._send_udp(PACKET_TYPE_KEEPALIVE, b"")
                failures = repairs = 0
            try:
                await asyncio.wait_for(self._check_routes.wait(), timeout=delay)
            except asyncio.TimeoutError:
                pass
            self._check_routes.clear()

    def handle_udp_datagram(self, data: bytes, addr: tuple[str, int]) -> None:
        session = self.session
        if session is None or self.tun is None:
            return
        try:
            header = parse_header(data)
            if header.session_id != session.session_id or header.packet_type == PACKET_TYPE_DISCONNECT:
                return
            plaintext = header.decrypt(data, session.s2c_cipher)
            if not session.replay.accept(header.seq):
                return
            if header.packet_type == PACKET_TYPE_DATA:
                length = ipv4_length(plaintext)
                if plaintext[16:20] != session.packed_vip:
                    return
            self._last_udp_received = asyncio.get_running_loop().time()
            self._udp_received.set()
            if header.packet_type == PACKET_TYPE_DATA and self.tun_writer is not None:
                self.tun_writer.offer(plaintext[:length])
        except ProtocolError:
            return

    async def control_heartbeat_loop(self, reader, writer) -> None:
        while True:
            await asyncio.sleep(15)
            await write_frame(writer, {"type": "heartbeat"})
            response = await asyncio.wait_for(read_frame(reader), timeout=10)
            self._validate_heartbeat(response)

    @staticmethod
    def _validate_heartbeat(response: dict) -> None:
        if response.get("type") == "error":
            raise ProtocolError(str(response.get("message", "server error")))
        if response.get("type") != "heartbeat":
            raise ProtocolError("server did not acknowledge heartbeat")

    async def udp_keepalive_loop(self) -> None:
        while True:
            await asyncio.sleep(UDP_KEEPALIVE_INTERVAL)
            self._send_udp(PACKET_TYPE_KEEPALIVE, b"")
            self._check_udp_health(asyncio.get_running_loop().time())

    async def stop_file_loop(self) -> None:
        if not self.config.stop_file:
            await asyncio.Future()
            return
        stop_path = Path(self.config.stop_file)
        while True:
            if stop_path.exists():
                try:
                    stop_path.unlink()
                except OSError:
                    pass
                self._stop.set()
                return
            await asyncio.sleep(1)

    def _send_udp(self, packet_type: int, plaintext: bytes) -> None:
        if self.udp_transport is None or self.server_udp_addr is None or self.session is None:
            return
        data = seal_packet(
            packet_type,
            self.session.session_id,
            self.session.next_seq(),
            plaintext,
            self.session.c2s_cipher,
        )
        try:
            self.udp_transport.sendto(data, self.server_udp_addr)
        except OSError as exc:
            if not isinstance(self.network, WindowsClientNetwork):
                raise
            self._report_udp_error(exc)

    def _report_udp_error(self, exc: Exception) -> None:
        now = time.monotonic()
        if now - self._last_udp_error >= 5:
            self._recovery_log(f"UDP error: {exc}")
            self._last_udp_error = now

    async def cleanup(self) -> None:
        try:
            if self.network is not None:
                self.network.cleanup()
        finally:
            if self.udp_transport is not None:
                self.udp_transport.close()
            if self.tun is not None:
                self.tun.close()


def _token_from_arg(value: str | None) -> str:
    token = value or os.environ.get("PYVPN_TOKEN")
    if not token:
        raise SystemExit("token is required: pass --token or set PYVPN_TOKEN")
    return token


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Run the pyvpn client",
        epilog="Manage saved servers with: pyvpn-client servers --file PATH --help",
    )
    parser.add_argument("--server-host")
    parser.add_argument("--control-port", type=int)
    parser.add_argument("--token")
    parser.add_argument("--cert-fingerprint")
    parser.add_argument("--profiles", help="Path to a saved servers.json file")
    parser.add_argument("--server-id", help="Saved server_id to use instead of the active server")
    parser.add_argument("--client-id", default=str(uuid.uuid4()))
    parser.add_argument("--tun", dest="tun_name")
    parser.add_argument("--mtu", type=int)
    parser.add_argument("--no-dns", action="store_true")
    parser.add_argument(
        "--reconnect",
        action="store_true",
        help="Keep retrying after transient tunnel or network failures.",
    )
    parser.add_argument(
        "--bypass-ip",
        action="append",
        default=[],
        help="IPv4 address or hostname that must stay outside the VPN, repeatable. "
        "Use this for SSH client IPs when testing over SSH.",
    )
    parser.add_argument(
        "--stop-file",
        help="Path to a file that requests graceful shutdown when it appears.",
    )
    parser.add_argument(
        "--dns-state-file",
        help="macOS DNS backup state path; ignored on other platforms.",
    )
    parser.add_argument(
        "--ready-file",
        help="Write this file after the VPN routes and DNS are ready, then remove it on exit.",
    )
    parser.add_argument("--server-ip-override", help=argparse.SUPPRESS)
    parser.add_argument("--guard-data-dir", help=argparse.SUPPRESS)
    return parser


async def async_main(
    argv: list[str] | None = None, *, on_ready: Callable[[], None] | None = None
) -> None:
    args = build_parser().parse_args(argv)
    profile = None
    if args.profiles:
        try:
            profile = selected_profile(Path(args.profiles), args.server_id)
        except ProfileError as exc:
            raise SystemExit(str(exc)) from exc
    elif args.server_id:
        raise SystemExit("--server-id requires --profiles")

    server_host = args.server_host or (profile.server_host if profile else None)
    cert_fingerprint = args.cert_fingerprint or (profile.cert_fingerprint if profile else None)
    if not server_host:
        raise SystemExit("server host is required: pass --server-host or --profiles")
    if not cert_fingerprint:
        raise SystemExit(
            "certificate fingerprint is required: pass --cert-fingerprint or --profiles"
        )
    token = args.token or (profile.token if profile else None)
    control_port = (
        args.control_port
        if args.control_port is not None
        else (profile.control_port if profile else 8443)
    )
    tun_name = args.tun_name or (profile.tun_name if profile else "pyvpn0")
    mtu = args.mtu if args.mtu is not None else (profile.mtu if profile else DEFAULT_MTU)
    no_dns = args.no_dns or (profile.no_dns if profile else False)
    bypass_ips = [*(profile.bypass_ips if profile else ()), *args.bypass_ip]
    config = ClientConfig(
        server_host=server_host,
        control_port=control_port,
        token=_token_from_arg(token),
        cert_fingerprint=cert_fingerprint,
        client_id=args.client_id,
        tun_name=tun_name,
        mtu=mtu,
        manage_dns=not no_dns,
        bypass_ips=[resolve_ipv4(value) for value in bypass_ips],
        stop_file=args.stop_file,
        dns_state_file=args.dns_state_file,
        ready_file=args.ready_file,
        server_ip_override=args.server_ip_override,
        guard_data_dir=args.guard_data_dir,
    )
    await VpnClient(config, on_ready=on_ready).run()


def main() -> None:
    if len(sys.argv) > 1 and sys.argv[1] == "servers":
        from .profiles import main as profiles_main

        profiles_main(sys.argv[2:])
        return
    argv = sys.argv[1:]
    args = build_parser().parse_args(argv)
    try:
        if not args.reconnect:
            asyncio.run(async_main())
            return
        if not any(value == "--client-id" or value.startswith("--client-id=") for value in argv):
            argv = [*argv, "--client-id", args.client_id]
        stop_path = Path(args.stop_file) if args.stop_file else None
        attempt = 0
        while True:
            if _consume_stop_file(stop_path):
                return
            try:
                asyncio.run(async_main(argv))
                return
            except (
                TunnelUnavailableError, TimeoutError, ConnectionError, OSError, EOFError
            ) as exc:
                if _consume_stop_file(stop_path):
                    return
                delay = CLI_RECONNECT_DELAYS[min(attempt, len(CLI_RECONNECT_DELAYS) - 1)]
                attempt += 1
                print(f"connection interrupted: {exc}; retrying in {delay}s", file=sys.stderr)
                deadline = time.monotonic() + delay
                while time.monotonic() < deadline:
                    if _consume_stop_file(stop_path):
                        return
                    time.sleep(min(0.2, max(0, deadline - time.monotonic())))
    except AuthenticationError as exc:
        raise SystemExit(str(exc)) from None


def _consume_stop_file(path: Path | None) -> bool:
    if path is None or not path.is_file():
        return False
    try:
        path.unlink()
    except OSError:
        pass
    return True


if __name__ == "__main__":
    main()
