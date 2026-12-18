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
from .constants import CONTROL_VERSION, DEFAULT_MTU, PACKET_TYPE_DATA, PACKET_TYPE_KEEPALIVE
from .crypto import SessionKeys, TunnelCipher
from .errors import AuthenticationError, PlatformError, ProtocolError, TunnelUnavailableError
from .framing import read_frame, write_frame
from .ingress import OrderedTunWriter
from .ip import inspect_ipv4
from .packet import open_packet, parse_header, seal_packet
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
WINDOWS_ROUTE_CHECK_INTERVAL = 10.0
WINDOWS_ROUTE_FAILURE_LIMIT = 2
CLI_RECONNECT_DELAYS = (1, 2, 4, 8, 15, 30)


def _resolve_control_ip(host: str, fallback: str | None) -> str:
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

    def next_seq(self) -> int:
        self.tx_seq += 1
        return self.tx_seq


class ClientUdpProtocol(asyncio.DatagramProtocol):
    def __init__(self, client: "VpnClient"):
        self.client = client

    def datagram_received(self, data: bytes, addr) -> None:
        self.client.handle_udp_datagram(data, addr)

    def error_received(self, exc: Exception) -> None:
        print(f"UDP error: {exc}")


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
        self._last_udp_received: float | None = None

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
        server_ip = _resolve_control_ip(
            self.config.server_host, self.config.server_ip_override
        )
        if (
            current_platform == "Windows"
            and self.config.guard_data_dir
            and server_ip != self.config.server_ip_override
        ):
            from .windows_guard import WindowsPublicGuard

            await asyncio.to_thread(
                WindowsPublicGuard(Path(self.config.guard_data_dir)).enable, [server_ip]
            )
        print(f"resolved server IPv4: {server_ip}", flush=True)
        try:
            reader, writer = await asyncio.wait_for(
                self._open_control(server_ip), timeout=CONTROL_CONNECT_TIMEOUT
            )
        except TimeoutError as exc:
            raise TunnelUnavailableError("control connection timed out") from exc
        try:
            await self._send_hello(writer)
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
            self.session = self._parse_accept(accept, server_ip=server_ip)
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
            self.udp_transport, _ = await create_udp_endpoint(
                lambda: ClientUdpProtocol(self), ("0.0.0.0", 0)
            )
            self.server_udp_addr = (self.session.udp_host, self.session.udp_port)
            await self._await_udp_ready()
            self._write_ready_file()
            if self.on_ready:
                self.on_ready()
            print("VPN tunnel is running", flush=True)

            tasks = [
                asyncio.create_task(self.tun_to_udp_loop()),
                asyncio.create_task(self.tun_writer.run()),
                asyncio.create_task(self.control_heartbeat_loop(reader, writer)),
                asyncio.create_task(self.udp_keepalive_loop()),
                asyncio.create_task(self.stop_file_loop()),
                asyncio.create_task(self._stop.wait()),
            ]
            if isinstance(self.network, WindowsClientNetwork):
                tasks.append(asyncio.create_task(self.windows_route_health_loop()))
            try:
                done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
                for task in done:
                    task.result()
            finally:
                for task in tasks:
                    task.cancel()
                await asyncio.gather(*tasks, return_exceptions=True)
        finally:
            try:
                try:
                    await asyncio.wait_for(write_frame(writer, {"type": "disconnect"}), timeout=2)
                except Exception:  # noqa: BLE001
                    pass
                finally:
                    self._clear_ready_file()
                    writer.close()
                try:
                    await asyncio.wait_for(writer.wait_closed(), timeout=5)
                except (ConnectionError, OSError, ssl.SSLError, TimeoutError, EOFError):
                    pass
            finally:
                await self.cleanup()

    async def _await_udp_ready(self) -> None:
        loop = asyncio.get_running_loop()
        deadline = loop.time() + UDP_PROBE_TIMEOUT
        while not self._udp_received.is_set():
            self._send_udp(PACKET_TYPE_KEEPALIVE, b"")
            remaining = deadline - loop.time()
            if remaining <= 0:
                break
            try:
                await asyncio.wait_for(
                    self._udp_received.wait(), timeout=min(UDP_PROBE_INTERVAL, remaining)
                )
            except TimeoutError:
                pass
        if not self._udp_received.is_set():
            raise TunnelUnavailableError(
                "UDP tunnel did not respond; check outbound UDP to "
                f"{self.server_udp_addr[0]}:{self.server_udp_addr[1]}"
            )
        print("encrypted UDP path confirmed", flush=True)

    def _check_udp_health(self, now: float) -> None:
        if self._last_udp_received is not None and now - self._last_udp_received > UDP_STALE_TIMEOUT:
            raise TunnelUnavailableError("UDP tunnel stopped responding; reconnecting")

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
            writer.close()
            await writer.wait_closed()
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
                "capabilities": ["ipv4", "dns", "chacha20-poly1305"],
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
                    info = inspect_ipv4(packet)
                except ProtocolError:
                    continue
                if str(info.source) != self.session.client_vip:
                    continue
                self._send_udp(PACKET_TYPE_DATA, packet[: info.total_length])

    async def windows_route_health_loop(self) -> None:
        if not isinstance(self.network, WindowsClientNetwork):
            return
        failures = 0
        while True:
            try:
                await asyncio.to_thread(self.network.verify)
            except PlatformError as exc:
                failures += 1
                if failures >= WINDOWS_ROUTE_FAILURE_LIMIT:
                    try:
                        await asyncio.to_thread(self.network.repair)
                        await asyncio.to_thread(self.network.verify)
                    except PlatformError as repair_exc:
                        raise TunnelUnavailableError(
                            f"Windows route or DNS changed: {repair_exc}"
                        ) from repair_exc
                    print("Windows route and DNS repaired after network change", flush=True)
                    self._send_udp(PACKET_TYPE_KEEPALIVE, b"")
                    failures = 0
                else:
                    print(f"Windows route check failed; checking again: {exc}", flush=True)
            else:
                failures = 0
            await asyncio.sleep(WINDOWS_ROUTE_CHECK_INTERVAL)

    def handle_udp_datagram(self, data: bytes, addr: tuple[str, int]) -> None:
        session = self.session
        if session is None or self.tun is None:
            return
        try:
            header = parse_header(data)
            if header.session_id != session.session_id:
                return
            header, plaintext = open_packet(data, session.s2c_cipher)
            if not session.replay.accept(header.seq):
                return
            self._last_udp_received = asyncio.get_running_loop().time()
            self._udp_received.set()
            if header.packet_type == PACKET_TYPE_KEEPALIVE:
                return
            info = inspect_ipv4(plaintext)
            if str(info.destination) != session.client_vip:
                return
            if self.tun_writer is not None:
                self.tun_writer.offer(plaintext[: info.total_length])
        except ProtocolError:
            return

    async def control_heartbeat_loop(self, reader, writer) -> None:
        while True:
            await asyncio.sleep(15)
            await write_frame(writer, {"type": "heartbeat"})
            response = await asyncio.wait_for(read_frame(reader), timeout=10)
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
        self.udp_transport.sendto(data, self.server_udp_addr)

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


async def async_main(argv: list[str] | None = None) -> None:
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
    await VpnClient(config).run()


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
