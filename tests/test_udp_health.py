from __future__ import annotations

import asyncio
import ipaddress
from dataclasses import replace
from pathlib import Path
from unittest.mock import AsyncMock, Mock

import pytest

from pyvpn import client as client_module
from pyvpn.client import ClientConfig, ClientSession, VpnClient
from pyvpn.constants import CONTROL_VERSION, PACKET_TYPE_DATA, PACKET_TYPE_KEEPALIVE
from pyvpn.crypto import TunnelCipher, new_session_keys
from pyvpn.errors import (
    AuthenticationError,
    PlatformError,
    PowerShellTimeoutError,
    ProtocolError,
    TunnelUnavailableError,
)
from pyvpn.framing import encode_frame
from pyvpn.packet import open_packet, seal_packet
from pyvpn.routes import WindowsClientNetwork
from pyvpn.windows_guard import WindowsPublicGuard


class FakeUdpTransport:
    def __init__(self) -> None:
        self.sent: list[tuple[bytes, tuple[str, int]]] = []

    def sendto(self, data: bytes, address: tuple[str, int]) -> None:
        self.sent.append((data, address))


def make_client() -> tuple[VpnClient, FakeUdpTransport]:
    config = ClientConfig(
        server_host="127.0.0.1",
        control_port=8443,
        token="test-token",
        cert_fingerprint="sha256:" + "a" * 64,
        client_id="test-client",
        tun_name="pyvpn0",
        mtu=1280,
        manage_dns=True,
        bypass_ips=[],
        stop_file=None,
    )
    keys = new_session_keys()
    client = VpnClient(config)
    client.session = ClientSession(
        session_id=7,
        client_vip="10.8.0.2",
        server_vip="10.8.0.1",
        dns="1.1.1.1",
        udp_host="127.0.0.1",
        udp_port=8444,
        keys=keys,
        c2s_cipher=TunnelCipher(keys.c2s),
        s2c_cipher=TunnelCipher(keys.s2c),
    )
    client.tun = object()
    transport = FakeUdpTransport()
    client.udp_transport = transport
    client.server_udp_addr = ("127.0.0.1", 8444)
    return client, transport


def test_guarded_client_reuses_pinned_ip_for_matching_udp_hostname(monkeypatch) -> None:
    client, _ = make_client()
    client.config.server_host = "vpn.example.com"
    client.config.server_ip_override = "203.0.113.10"
    keys = new_session_keys()
    monkeypatch.setattr(
        client_module,
        "resolve_ipv4",
        lambda _host: (_ for _ in ()).throw(AssertionError("unexpected DNS lookup")),
    )
    session = client._parse_accept(
        {
            "type": "accept",
            "version": CONTROL_VERSION,
            "session_id": 8,
            "client_vip": "10.8.0.2/24",
            "server_vip": "10.8.0.1",
            "dns": ["1.1.1.1"],
            "udp_endpoint": {"host": "vpn.example.com", "port": 8444},
            "crypto": keys.to_json(),
        }
    )
    assert session.udp_host == "203.0.113.10"


def test_client_uses_server_supplied_udp_ip_for_distinct_hostname(monkeypatch) -> None:
    client, _ = make_client()
    client.config.guard_data_dir = "C:/pyvpn-data"
    keys = new_session_keys()
    monkeypatch.setattr(
        client_module,
        "resolve_ipv4",
        lambda _host: (_ for _ in ()).throw(AssertionError("unexpected DNS lookup")),
    )
    accept = {
        "type": "accept",
        "version": CONTROL_VERSION,
        "session_id": 8,
        "client_vip": "10.8.0.2/24",
        "server_vip": "10.8.0.1",
        "dns": ["1.1.1.1"],
        "udp_endpoint": {"host": "udp.example.com", "ipv4": "203.0.113.20", "port": 8444},
        "crypto": keys.to_json(),
    }
    assert client._parse_accept(accept).udp_host == "203.0.113.20"
    accept["udp_endpoint"]["ipv4"] = "bad.example.com"
    with pytest.raises(ProtocolError, match="invalid UDP IPv4"):
        client._parse_accept(accept)


def test_unguarded_client_keeps_resolving_udp_hostname(monkeypatch) -> None:
    client, _ = make_client()
    keys = new_session_keys()
    monkeypatch.setattr(client_module, "resolve_ipv4", lambda _host: "203.0.113.21")
    session = client._parse_accept(
        {
            "type": "accept",
            "version": CONTROL_VERSION,
            "session_id": 8,
            "client_vip": "10.8.0.2/24",
            "server_vip": "10.8.0.1",
            "dns": ["1.1.1.1"],
            "udp_endpoint": {
                "host": "udp.example.com", "ipv4": "203.0.113.20", "port": 8444
            },
            "crypto": keys.to_json(),
        }
    )
    assert session.udp_host == "203.0.113.21"


def test_client_prefers_connected_ip_over_stale_server_dns(monkeypatch) -> None:
    client, _ = make_client()
    client.config.server_host = "vpn.example.com"
    keys = new_session_keys()
    monkeypatch.setattr(
        client_module,
        "resolve_ipv4",
        lambda _host: (_ for _ in ()).throw(AssertionError("unexpected DNS lookup")),
    )
    session = client._parse_accept(
        {
            "type": "accept",
            "version": CONTROL_VERSION,
            "session_id": 8,
            "client_vip": "10.8.0.2/24",
            "server_vip": "10.8.0.1",
            "dns": ["1.1.1.1"],
            "udp_endpoint": {
                "host": "vpn.example.com", "ipv4": "203.0.113.10", "port": 8444
            },
            "crypto": keys.to_json(),
        },
        server_ip="203.0.113.11",
    )
    assert session.udp_host == "203.0.113.11"


def test_guarded_worker_never_follows_dns_changes_on_reconnect(monkeypatch) -> None:
    lookup = Mock(return_value="203.0.113.99")
    monkeypatch.setattr(client_module, "resolve_ipv4", lookup)
    assert client_module._resolve_control_ip("vpn.example.com", "203.0.113.9", pinned=True) == "203.0.113.9"
    with pytest.raises(PlatformError, match="pinned"):
        client_module._resolve_control_ip("vpn.example.com", None, pinned=True)
    lookup.assert_not_called()


def test_control_host_is_resolved_again_before_falling_back(monkeypatch) -> None:
    values = iter(["203.0.113.10", "203.0.113.11"])
    monkeypatch.setattr(client_module, "resolve_ipv4", lambda _host: next(values))
    assert client_module._resolve_control_ip("vpn.example.com", "203.0.113.9") == "203.0.113.10"
    assert client_module._resolve_control_ip("vpn.example.com", "203.0.113.9") == "203.0.113.11"

    def failed(_host: str) -> str:
        raise OSError("DNS unavailable")

    monkeypatch.setattr(client_module, "resolve_ipv4", failed)
    assert client_module._resolve_control_ip("vpn.example.com", "203.0.113.9") == "203.0.113.9"
    with pytest.raises(OSError, match="DNS unavailable"):
        client_module._resolve_control_ip("vpn.example.com", None)


def test_client_waits_for_authenticated_udp_response() -> None:
    async def scenario() -> None:
        client, transport = make_client()
        probe = asyncio.create_task(client._await_udp_ready())
        await asyncio.sleep(0)
        assert len(transport.sent) == 1
        assert not probe.done()

        wrong_key = TunnelCipher(new_session_keys().s2c)
        invalid = seal_packet(PACKET_TYPE_KEEPALIVE, 7, 1, b"", wrong_key)
        client.handle_udp_datagram(invalid, client.server_udp_addr)
        assert not probe.done()

        reply = seal_packet(PACKET_TYPE_KEEPALIVE, 7, 1, b"", client.session.s2c_cipher)
        client.handle_udp_datagram(reply, client.server_udp_addr)
        await probe
        assert client._last_udp_received is not None

    asyncio.run(scenario())


def test_client_reports_missing_udp_path(monkeypatch) -> None:
    # Leave room for multiple event loop ticks on a busy Windows runner.
    monkeypatch.setattr(client_module, "UDP_PROBE_TIMEOUT", 0.2)
    monkeypatch.setattr(client_module, "UDP_PROBE_INTERVAL", 0.02)

    async def scenario() -> None:
        client, transport = make_client()
        with pytest.raises(TunnelUnavailableError, match="UDP tunnel did not respond"):
            await client._await_udp_ready()
        assert len(transport.sent) >= 2

    asyncio.run(scenario())


def test_client_detects_udp_stall_after_connection() -> None:
    client, _ = make_client()
    client._last_udp_received = 10.0
    client._check_udp_health(10.0 + client_module.UDP_STALE_TIMEOUT)
    with pytest.raises(TunnelUnavailableError, match="stopped responding"):
        client._check_udp_health(10.0 + client_module.UDP_STALE_TIMEOUT + 1)


def test_windows_delayed_partial_heartbeat_keeps_one_reader(monkeypatch):
    monkeypatch.setattr(client_module, "WINDOWS_HEARTBEAT_INTERVAL", 0.01)
    monkeypatch.setattr(client_module, "WINDOWS_HEARTBEAT_TIMEOUT", 0.03)
    monkeypatch.setattr(client_module, "WINDOWS_HEARTBEAT_GRACE", 2.0)

    async def scenario():
        client, _ = make_client()
        reader = asyncio.StreamReader()
        sent = asyncio.Queue()
        writer = Mock(write=sent.put_nowait, drain=AsyncMock())
        task = asyncio.create_task(client._windows_heartbeat(reader, writer))
        frame = encode_frame({"type": "heartbeat"})
        try:
            assert await sent.get() == frame
            reader.feed_data(frame[:6])
            await asyncio.sleep(0.1)
            assert not task.done() and sent.empty()
            reader.feed_data(frame[6:])
            assert await sent.get() == frame
            reader.feed_eof()
            with pytest.raises(asyncio.IncompleteReadError):
                await task
        finally:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)

    asyncio.run(asyncio.wait_for(scenario(), 4))


def test_windows_control_stall_is_bounded(monkeypatch):
    monkeypatch.setattr(client_module, "WINDOWS_HEARTBEAT_INTERVAL", 0.01)
    monkeypatch.setattr(client_module, "WINDOWS_HEARTBEAT_TIMEOUT", 0.02)
    monkeypatch.setattr(client_module, "WINDOWS_HEARTBEAT_GRACE", 0.03)

    async def scenario():
        client, _ = make_client()
        writer = Mock(drain=AsyncMock())
        with pytest.raises(asyncio.TimeoutError):
            await client._windows_heartbeat(asyncio.StreamReader(), writer)
        writer.write.assert_called_once()

    asyncio.run(asyncio.wait_for(scenario(), 3))


def test_windows_missing_probe_does_not_change_socket_or_session(monkeypatch):
    monkeypatch.setattr(client_module, "WINDOWS_UDP_INTERVAL", 0.01)
    monkeypatch.setattr(client_module, "UDP_PROBE_INTERVAL", 0.01)

    async def scenario():
        client, transport = make_client()
        original = client.session
        client._last_udp_received = asyncio.get_running_loop().time() - 30
        client._udp_received.set()
        client._replace_udp_endpoint = AsyncMock()
        task = asyncio.create_task(client._windows_udp_watch())
        try:
            while len(transport.sent) < 2:
                await asyncio.sleep(0.005)
            reply = seal_packet(PACKET_TYPE_KEEPALIVE, 7, 1, b"", original.s2c_cipher)
            client.handle_udp_datagram(reply, client.server_udp_addr)
            await asyncio.sleep(0.05)
            assert not task.done() and client.session is original
            client._replace_udp_endpoint.assert_not_awaited()
        finally:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)

    asyncio.run(asyncio.wait_for(scenario(), 3))


def test_windows_old_socket_cannot_confirm_or_close_new_path():
    async def scenario():
        client, transport = make_client()
        old = client_module.ClientUdpProtocol(client)
        old.connection_made(transport)
        client.udp_transport = FakeUdpTransport()
        reply = seal_packet(PACKET_TYPE_KEEPALIVE, 7, 1, b"", client.session.s2c_cipher)
        old.datagram_received(reply, client.server_udp_addr)
        old.connection_lost(None)
        assert not client._udp_received.is_set()
        assert not client._udp_wake.is_set()
        assert client.udp_transport is not None

    asyncio.run(scenario())


@pytest.mark.parametrize("changed", ["client_vip", "server_vip", "dns", "udp_host", "udp_port"])
def test_windows_reauthentication_refuses_network_changes(changed):
    client, _ = make_client()
    previous = client.session
    value = 8445 if changed == "udp_port" else "192.0.2.9"
    changed_session = replace(previous, **{changed: value})
    client._authenticate = AsyncMock(return_value=(object(), changed_session))
    with pytest.raises(TunnelUnavailableError, match="settings changed"):
        asyncio.run(client._reauthenticate_windows("127.0.0.1"))
    assert client.session is previous and client.server_udp_addr is None


def test_windows_reauthentication_requires_active_guard(monkeypatch, tmp_path):
    client, _ = make_client()
    client.config.guard_data_dir = str(tmp_path)
    client._authenticate = AsyncMock(return_value=(object(), replace(client.session, session_id=9)))
    client._await_udp_ready = AsyncMock()
    monkeypatch.setattr(WindowsPublicGuard, "active", lambda _: False)
    with pytest.raises(PlatformError, match="guard is inactive"):
        asyncio.run(client._reauthenticate_windows("127.0.0.1"))
    client._await_udp_ready.assert_not_awaited()
    assert client.server_udp_addr is None


def test_windows_handover_retries_network_errors_but_not_authentication(monkeypatch):
    client, _ = make_client()
    monkeypatch.setattr(client_module, "WINDOWS_REAUTH_DELAYS", (0, 0))
    accepted = (object(), replace(client.session, session_id=9))
    client._authenticate = AsyncMock(side_effect=[OSError("no route"), ConnectionResetError(), accepted])
    assert asyncio.run(client._retry_windows_control("127.0.0.1")) == accepted
    assert client._authenticate.await_count == 3
    client._authenticate = AsyncMock(side_effect=AuthenticationError("bad certificate"))
    with pytest.raises(AuthenticationError):
        asyncio.run(client._retry_windows_control("127.0.0.1"))
    client._authenticate.assert_awaited_once()


def test_windows_stalled_handshake_retries_in_place_and_checks_udp(monkeypatch, tmp_path):
    client, _ = make_client()
    client.config.guard_data_dir = str(tmp_path)
    client.config.ready_file = str(tmp_path / "client.ready")
    original_tun = client.tun
    stale_writer = Mock()
    new_session = replace(client.session, session_id=8)
    monkeypatch.setattr(WindowsPublicGuard, "active", lambda _: True)
    monkeypatch.setattr(client_module, "WINDOWS_REAUTH_ATTEMPT_TIMEOUT", 0.1)
    monkeypatch.setattr(client_module, "WINDOWS_REAUTH_DELAYS", (0,))

    async def authenticate(_host):
        if client._authenticate.await_count == 1:
            client._control_writer = stale_writer
            await asyncio.Future()
        stale_writer.transport.abort.assert_called_once()
        assert client.server_udp_addr is None
        return reader, new_session

    async def probe(timeout):
        assert client.session is new_session
        assert not Path(client.config.ready_file).exists()
        return client._replace_udp_endpoint.await_count > 0

    reader = object()
    client._authenticate = AsyncMock(side_effect=authenticate)
    client._probe_udp = AsyncMock(side_effect=probe)
    client._replace_udp_endpoint = AsyncMock()
    assert asyncio.run(client._reauthenticate_windows("127.0.0.1")) is reader
    assert client._authenticate.await_count == 2
    assert client._probe_udp.await_count == 2
    client._replace_udp_endpoint.assert_awaited_once()
    assert client.tun is original_tun
    assert Path(client.config.ready_file).is_file()


def test_windows_control_retry_exhaustion_aborts_every_writer(monkeypatch):
    client, _ = make_client()
    writers = []
    monkeypatch.setattr(client_module, "WINDOWS_REAUTH_DELAYS", (0, 0))

    async def interrupted(_host):
        client._control_writer = Mock()
        writers.append(client._control_writer)
        raise ConnectionResetError()

    client._authenticate = interrupted
    with pytest.raises(TunnelUnavailableError, match="after 3 attempts"):
        asyncio.run(client._retry_windows_control("127.0.0.1"))
    assert len(writers) == 3
    for writer in writers:
        writer.transport.abort.assert_called_once()
    assert client._control_writer is None


def test_desktop_control_eof_requires_a_live_udp_path():
    async def scenario():
        client, _ = make_client()
        client.session.udp_continuity = True
        client._control_writer = Mock()
        client._last_udp_received = asyncio.get_running_loop().time()
        client._probe_udp = AsyncMock(return_value=False)
        client.control_heartbeat_loop = AsyncMock(side_effect=EOFError())
        with pytest.raises(TunnelUnavailableError, match="UDP unresponsive"):
            await client._watch_control(None)
        assert client._control_writer is None
        client._probe_udp.assert_awaited_once()

    asyncio.run(scenario())


def test_desktop_control_error_does_not_detach_on_protocol_rejection():
    client, _ = make_client()
    client.session.udp_continuity = True
    client._last_udp_received = 1.0
    client._probe_udp = AsyncMock()
    client.control_heartbeat_loop = AsyncMock(side_effect=ProtocolError("rejected"))
    with pytest.raises(ProtocolError, match="rejected"):
        asyncio.run(client._watch_control(None))
    client._probe_udp.assert_not_called()


def test_guarded_long_outage_retries_same_node_in_place(monkeypatch, tmp_path):
    client, _ = make_client()
    client.config.guard_data_dir = str(tmp_path)
    monkeypatch.setattr(client_module, "WINDOWS_REAUTH_DELAYS", (0, 0))
    monkeypatch.setattr(client_module, "WINDOWS_REAUTH_LONG_DELAY", 0)
    accepted = (object(), client.session)
    client._authenticate = AsyncMock(side_effect=[OSError("offline")] * 6 + [accepted])
    assert asyncio.run(client._retry_windows_control("127.0.0.1")) is accepted
    assert all(call.args == ("127.0.0.1",) for call in client._authenticate.await_args_list)


def test_guard_monitor_replaces_missing_rules_without_disabling(monkeypatch, tmp_path):
    client, _ = make_client()
    client.config.guard_data_dir = str(tmp_path)
    monkeypatch.setattr(client_module, "WINDOWS_GUARD_CHECK_INTERVAL", 0)
    monkeypatch.setattr(WindowsPublicGuard, "active", Mock(side_effect=[
        PlatformError("busy"), True, False, RuntimeError("finished")
    ]))
    monkeypatch.setattr(WindowsPublicGuard, "enable", Mock())
    monkeypatch.setattr(WindowsPublicGuard, "disable", Mock())
    with pytest.raises(RuntimeError, match="finished"):
        asyncio.run(client._watch_windows_guard("127.0.0.1"))
    WindowsPublicGuard.enable.assert_called_once_with(["127.0.0.1", "127.0.0.1"], "10.8.0.2")
    WindowsPublicGuard.disable.assert_not_called()


def test_windows_repeated_control_loss_keeps_adapter_but_bounds_recovery(monkeypatch, tmp_path):
    client, transport = make_client()
    client.config.guard_data_dir = str(tmp_path)
    original_tun = client.tun
    monkeypatch.setattr(WindowsPublicGuard, "active", lambda _: True)
    monkeypatch.setattr(client_module, "WINDOWS_REAUTH_BURST_LIMIT", 2)
    client._windows_heartbeat = AsyncMock(side_effect=ConnectionResetError())
    client._authenticate = AsyncMock(side_effect=[
        (object(), replace(client.session, session_id=8)),
        (object(), replace(client.session, session_id=9)),
    ])
    client._probe_udp = AsyncMock(return_value=True)
    client.on_ready = Mock()
    with pytest.raises(TunnelUnavailableError, match="repeated Windows link failures"):
        asyncio.run(client._windows_link(object(), "127.0.0.1"))
    assert client._authenticate.await_count == client.on_ready.call_count == 2
    assert client.udp_transport is transport and client.tun is original_tun


def test_windows_cancel_stops_in_place_recovery(monkeypatch):
    client, _ = make_client()
    client.config.guard_data_dir = "unused"
    client._control_writer = Mock()
    monkeypatch.setattr(client_module, "WINDOWS_REAUTH_DELAYS", (30,))
    client._authenticate = AsyncMock(side_effect=OSError("no route"))

    async def scenario():
        reader = asyncio.StreamReader()
        reader.feed_eof()

        async def stop():
            while not client._authenticate.await_count:
                await asyncio.sleep(0.01)

        await client_module._run_until_first(client._windows_link(reader, "127.0.0.1"), stop())
        client._authenticate.assert_awaited_once()

    asyncio.run(asyncio.wait_for(scenario(), 2))


def test_windows_retry_backoff_resets_only_after_ready(monkeypatch, tmp_path):
    windows_gui = pytest.importorskip("pyvpn.windows_gui")
    calls = 0
    delays = []

    async def flaky(_args, *, on_ready):
        nonlocal calls
        calls += 1
        if calls == 4:
            on_ready()
        if calls < 6:
            raise TunnelUnavailableError("link interrupted")

    class Delays(tuple):
        def __getitem__(self, index):
            delays.append(index)
            return 0

    monkeypatch.setattr(windows_gui, "RECONNECT_DELAYS", Delays((0, 0, 0)))
    monkeypatch.setattr(windows_gui, "client_async_main", flaky)
    assert windows_gui._run_client_with_retries([], tmp_path / "stop") == 0
    assert delays == [0, 1, 2, 0, 1]


@pytest.mark.parametrize(
    ("message", "expected_error"),
    [
        ("server is full: 5 clients are already active", TunnelUnavailableError),
        ("authentication failed", AuthenticationError),
    ],
)
def test_client_retries_capacity_but_not_bad_token(
    monkeypatch, message: str, expected_error: type[Exception]
) -> None:
    client, _ = make_client()
    client.tun = None
    client.session = None
    client.udp_transport = None

    class FakeWriter:
        def close(self) -> None:
            pass

        async def wait_closed(self) -> None:
            pass

    async def fake_open(_address: str):
        return object(), FakeWriter()

    async def fake_hello(_writer) -> None:
        pass

    async def fake_read(_reader):
        return {"type": "error", "message": message}

    async def fake_write(_writer, _message) -> None:
        pass

    monkeypatch.setattr(client_module.platform, "system", lambda: "Linux")
    monkeypatch.setattr(client_module, "require_linux_root", lambda: None)
    monkeypatch.setattr(client_module, "resolve_ipv4", lambda _host: "127.0.0.1")
    monkeypatch.setattr(client, "_install_signal_handlers", lambda: None)
    monkeypatch.setattr(client, "_open_control", fake_open)
    monkeypatch.setattr(client, "_send_hello", fake_hello)
    monkeypatch.setattr(client_module, "read_frame", fake_read)
    monkeypatch.setattr(client_module, "write_frame", fake_write)

    with pytest.raises(expected_error):
        asyncio.run(client.run())


def test_windows_worker_retries_transient_failure(monkeypatch, tmp_path: Path) -> None:
    windows_gui = pytest.importorskip("pyvpn.windows_gui")
    attempts = 0

    async def flaky_client(_args: list[str], *, on_ready) -> None:
        nonlocal attempts
        attempts += 1
        if attempts < 3:
            raise TunnelUnavailableError("temporary UDP loss")

    monkeypatch.setattr(windows_gui, "client_async_main", flaky_client)
    monkeypatch.setattr(windows_gui, "RECONNECT_DELAYS", (0, 0))
    assert windows_gui._run_client_with_retries([], tmp_path / "stop") == 0
    assert attempts == 3


def test_windows_worker_keeps_retrying_until_network_recovers(monkeypatch, tmp_path: Path) -> None:
    windows_gui = pytest.importorskip("pyvpn.windows_gui")
    attempts = 0

    async def flaky_client(_args: list[str], *, on_ready) -> None:
        nonlocal attempts
        attempts += 1
        if attempts < 10:
            raise TunnelUnavailableError("temporary network loss")

    monkeypatch.setattr(windows_gui, "client_async_main", flaky_client)
    monkeypatch.setattr(windows_gui, "RECONNECT_DELAYS", (0,))
    assert windows_gui._run_client_with_retries([], tmp_path / "stop") == 0
    assert attempts == 10


@pytest.mark.parametrize(
    "failure",
    [
        asyncio.IncompleteReadError(b"", 4),
        PlatformError("Find-NetRoute: System Error 1232"),
    ],
)
def test_windows_worker_retries_route_and_control_failures(
    monkeypatch, tmp_path: Path, failure: Exception
) -> None:
    windows_gui = pytest.importorskip("pyvpn.windows_gui")
    attempts = 0

    async def flaky_client(_args: list[str], *, on_ready) -> None:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            raise failure

    monkeypatch.setattr(windows_gui, "client_async_main", flaky_client)
    monkeypatch.setattr(windows_gui, "RECONNECT_DELAYS", (0,))
    assert windows_gui._run_client_with_retries([], tmp_path / "stop") == 0
    assert attempts == 2


def test_slow_route_checks_never_repair_or_tear_down_the_tunnel(monkeypatch) -> None:
    client, transport = make_client()
    network = WindowsClientNetwork("pyvpn0", ["127.0.0.1"], "10.8.0.1", "1.1.1.1")
    client.network = network
    monkeypatch.setattr(client_module, "WINDOWS_ROUTE_CHECK_INTERVAL", 0)
    slow = PowerShellTimeoutError("PowerShell command timed out")
    network.verify = Mock(side_effect=[slow] * 10 + [None, RuntimeError("done")])
    network.repair = Mock()
    with pytest.raises(RuntimeError, match="done"):
        asyncio.run(client.windows_route_health_loop())
    network.repair.assert_not_called()
    assert not transport.sent


def test_verification_timeout_after_repair_waits_for_a_real_result(monkeypatch) -> None:
    client, transport = make_client()
    network = WindowsClientNetwork("pyvpn0", ["127.0.0.1"], "10.8.0.1", "1.1.1.1")
    client.network = network
    monkeypatch.setattr(client_module, "WINDOWS_ROUTE_CHECK_INTERVAL", 0)
    drift = PlatformError("server bypass route changed")
    slow = PowerShellTimeoutError("PowerShell command timed out")
    network.verify = Mock(side_effect=[drift, drift, slow, slow, None, RuntimeError("done")])
    network.repair = Mock()
    with pytest.raises(RuntimeError, match="done"):
        asyncio.run(client.windows_route_health_loop())
    network.repair.assert_called_once()
    assert len(transport.sent) == 1


def test_confirmed_route_drift_after_successful_repairs_is_bounded(monkeypatch) -> None:
    client, _ = make_client()
    network = WindowsClientNetwork("pyvpn0", ["127.0.0.1"], "10.8.0.1", "1.1.1.1")
    client.network = network
    monkeypatch.setattr(client_module, "WINDOWS_ROUTE_CHECK_INTERVAL", 0)
    network.verify = Mock(side_effect=PlatformError("server bypass route changed"))
    network.repair = Mock()
    with pytest.raises(TunnelUnavailableError, match="Windows route or DNS changed"):
        asyncio.run(asyncio.wait_for(client.windows_route_health_loop(), 3))
    assert network.repair.call_count == client_module.WINDOWS_ROUTE_REPAIR_LIMIT


def test_windows_route_drift_requests_reconnect(monkeypatch) -> None:
    client, _ = make_client()
    network = WindowsClientNetwork("pyvpn0", ["127.0.0.1"], "10.8.0.1", "1.1.1.1")
    client.network = network
    monkeypatch.setattr(client_module, "WINDOWS_ROUTE_CHECK_INTERVAL", 0)

    def route_changed() -> None:
        raise PlatformError("server bypass route changed")

    monkeypatch.setattr(network, "verify", route_changed)
    monkeypatch.setattr(network, "repair", lambda: (_ for _ in ()).throw(PlatformError("repair failed")))
    with pytest.raises(TunnelUnavailableError, match="Windows route or DNS changed"):
        asyncio.run(client.windows_route_health_loop())


def test_windows_route_health_tolerates_one_failed_check(monkeypatch) -> None:
    client, _ = make_client()
    network = WindowsClientNetwork("pyvpn0", ["127.0.0.1"], "10.8.0.1", "1.1.1.1")
    client.network = network
    monkeypatch.setattr(client_module, "WINDOWS_ROUTE_CHECK_INTERVAL", 0)
    checks = 0
    repairs = 0

    def intermittent_check() -> None:
        nonlocal checks
        checks += 1
        if checks in (1, 3, 4):
            raise PlatformError("Find-NetRoute: System Error 1232")
        if checks == 6:
            raise RuntimeError("test complete")

    def repair() -> None:
        nonlocal repairs
        repairs += 1

    monkeypatch.setattr(network, "verify", intermittent_check)
    monkeypatch.setattr(network, "repair", repair)
    with pytest.raises(RuntimeError, match="test complete"):
        asyncio.run(client.windows_route_health_loop())
    assert checks == 6
    assert repairs == 1


def test_windows_can_wait_for_a_missing_default_route(monkeypatch):
    client, _ = make_client()
    network = WindowsClientNetwork("pyvpn0", ["127.0.0.1"], "10.8.0.1", "1.1.1.1")
    client.network = network
    monkeypatch.setattr(client_module, "WINDOWS_ROUTE_CHECK_INTERVAL", 0)
    missing = PlatformError("default route not ready")
    network.verify = Mock(side_effect=[missing, missing, missing, None, RuntimeError("done")])
    network.repair = Mock(side_effect=[missing, None])
    with pytest.raises(RuntimeError, match="done"):
        asyncio.run(client.windows_route_health_loop())
    assert network.repair.call_count == 2


def test_client_forwards_wintun_batch_in_order() -> None:
    client, transport = make_client()

    def ipv4_packet(source: str, marker: int) -> bytes:
        header = bytearray(20)
        header[0] = 0x45
        header[2:4] = (21).to_bytes(2, "big")
        header[8] = 64
        header[9] = 6
        header[12:16] = ipaddress.IPv4Address(source).packed
        header[16:20] = ipaddress.IPv4Address("1.1.1.1").packed
        return bytes(header) + bytes([marker])

    class FakeBatchTun:
        calls = 0

        async def read_batch(self) -> list[bytes]:
            self.calls += 1
            if self.calls == 1:
                return [
                    ipv4_packet("10.8.0.2", 1),
                    ipv4_packet("10.8.0.3", 2),
                    ipv4_packet("10.8.0.2", 3),
                ]
            await asyncio.Future()

    tun = FakeBatchTun()
    client.tun = tun

    async def scenario() -> None:
        task = asyncio.create_task(client.tun_to_udp_loop())
        await asyncio.sleep(0.01)
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)

    asyncio.run(scenario())
    assert tun.calls == 2
    assert len(transport.sent) == 2
    plaintexts = [
        open_packet(data, client.session.c2s_cipher)[1]
        for data, _ in transport.sent
    ]
    assert [plaintext[-1] for plaintext in plaintexts] == [1, 3]
    assert all(
        open_packet(data, client.session.c2s_cipher)[0].packet_type == PACKET_TYPE_DATA
        for data, _ in transport.sent
    )


def test_windows_worker_does_not_retry_authentication_failure(
    monkeypatch, tmp_path: Path
) -> None:
    windows_gui = pytest.importorskip("pyvpn.windows_gui")
    async def bad_token(_args: list[str], *, on_ready) -> None:
        raise AuthenticationError("wrong token")

    monkeypatch.setattr(windows_gui, "client_async_main", bad_token)
    with pytest.raises(AuthenticationError):
        windows_gui._run_client_with_retries([], tmp_path / "stop")


def test_windows_worker_honors_stop_during_recovery(monkeypatch, tmp_path: Path) -> None:
    windows_gui = pytest.importorskip("pyvpn.windows_gui")
    stop_file = tmp_path / "stop"
    attempts = 0

    async def interrupted_client(_args: list[str], *, on_ready) -> None:
        nonlocal attempts
        attempts += 1
        stop_file.write_text("stop\n", encoding="ascii")
        raise TunnelUnavailableError("temporary UDP loss")

    monkeypatch.setattr(windows_gui, "client_async_main", interrupted_client)
    assert windows_gui._run_client_with_retries([], stop_file) == 0
    assert attempts == 1
    assert not stop_file.exists()


def test_windows_client_id_is_stable_across_restarts(tmp_path: Path, monkeypatch) -> None:
    windows_gui = pytest.importorskip("pyvpn.windows_gui")
    monkeypatch.setattr(windows_gui, "_machine_guid", lambda: "machine-a")
    path = tmp_path / "client.id"
    first = windows_gui._persistent_client_id(path)
    second = windows_gui._persistent_client_id(path)
    assert first == second
    assert path.read_text(encoding="ascii").strip() != first
    monkeypatch.setattr(windows_gui, "_machine_guid", lambda: "machine-b")
    assert windows_gui._persistent_client_id(path) != first


def test_cli_reconnect_keeps_one_client_id(monkeypatch) -> None:
    attempts: list[str] = []

    async def flaky_client(argv: list[str]) -> None:
        attempts.append(client_module.build_parser().parse_args(argv).client_id)
        if len(attempts) < 3:
            raise TunnelUnavailableError("temporary UDP loss")

    monkeypatch.setattr(client_module, "async_main", flaky_client)
    monkeypatch.setattr(client_module, "CLI_RECONNECT_DELAYS", (0,))
    monkeypatch.setattr(client_module.sys, "argv", ["pyvpn-client", "--reconnect"])
    client_module.main()
    assert len(attempts) == 3
    assert len(set(attempts)) == 1


def test_cli_reconnect_honors_stop_during_recovery(monkeypatch, tmp_path: Path) -> None:
    stop_file = tmp_path / "client.stop"
    attempts = 0

    async def interrupted_client(_argv: list[str]) -> None:
        nonlocal attempts
        attempts += 1
        stop_file.write_text("stop\n", encoding="ascii")
        raise TunnelUnavailableError("temporary UDP loss")

    monkeypatch.setattr(client_module, "async_main", interrupted_client)
    monkeypatch.setattr(
        client_module.sys,
        "argv",
        ["pyvpn-client", "--reconnect", "--stop-file", str(stop_file)],
    )
    client_module.main()
    assert attempts == 1
    assert not stop_file.exists()


def test_cli_reconnect_retries_control_eof(monkeypatch) -> None:
    attempts = 0

    async def disconnected(_argv: list[str]) -> None:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            raise asyncio.IncompleteReadError(b"", 4)

    monkeypatch.setattr(client_module, "async_main", disconnected)
    monkeypatch.setattr(client_module, "CLI_RECONNECT_DELAYS", (0,))
    monkeypatch.setattr(client_module.sys, "argv", ["pyvpn-client", "--reconnect"])
    client_module.main()
    assert attempts == 2


def test_cli_without_reconnect_keeps_one_shot_behavior(monkeypatch) -> None:
    attempts = 0

    async def failing_client() -> None:
        nonlocal attempts
        attempts += 1
        raise TunnelUnavailableError("temporary UDP loss")

    monkeypatch.setattr(client_module, "async_main", failing_client)
    monkeypatch.setattr(client_module.sys, "argv", ["pyvpn-client"])
    with pytest.raises(TunnelUnavailableError, match="temporary UDP loss"):
        client_module.main()
    assert attempts == 1


def test_online_client_launchers_enable_reconnect() -> None:
    root = Path(__file__).resolve().parents[1] / "scripts"
    windows = (root / "windows" / "install-client.ps1").read_text(encoding="utf-8")
    linux = (root / "linux" / "install-client.sh").read_text(encoding="utf-8")
    macos = (root / "macos" / "install-client.sh").read_text(encoding="utf-8")

    assert '`$argsList = @(\n  "--reconnect",' in windows
    assert 'ARGS=(\n  --reconnect' in linux
    assert 'ARGS=(\n  --reconnect' in macos
