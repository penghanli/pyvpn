from __future__ import annotations

import asyncio
import ipaddress
import ssl
import time
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from pyvpn import client as client_module
from pyvpn import server as server_module

from pyvpn.cert import generate_self_signed
from pyvpn.client import ClientConfig, VpnClient
from pyvpn.constants import (
    CONTROL_VERSION, PACKET_TYPE_DATA, PACKET_TYPE_DISCONNECT, PACKET_TYPE_KEEPALIVE, UDP_CONTINUITY,
)
from pyvpn.framing import read_frame, write_frame
from pyvpn.crypto import TunnelCipher, new_session_keys
from pyvpn.packet import open_packet, seal_packet
from pyvpn.server import ActiveSession, ServerConfig, VpnServer
from pyvpn.windows_guard import WindowsPublicGuard


def _server_config(token: str) -> ServerConfig:
    return ServerConfig(
        listen_host="127.0.0.1",
        control_port=0,
        udp_port=8444,
        public_host="127.0.0.1",
        token=token,
        certfile="unused",
        keyfile="unused",
        tun_name="pyvpn0",
        subnet="10.8.0.0/24",
        server_vip="10.8.0.1",
        client_vip="10.8.0.2",
        dns="1.1.1.1",
        mtu=1280,
        external_interface=None,
        session_timeout=60,
        max_clients=5,
    )


async def _authenticate(server_token: str, client_token: str) -> dict[str, object]:
    vpn_server = VpnServer(_server_config(server_token))
    listener = await asyncio.start_server(vpn_server.handle_control, "127.0.0.1", 0)
    port = listener.sockets[0].getsockname()[1]
    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        await write_frame(
            writer,
            {
                "type": "hello",
                "version": CONTROL_VERSION,
                "token": client_token,
                "client_id": "test-client",
                "mtu": 1280,
                "capabilities": ["ipv4"],
            },
        )
        response = await read_frame(reader)
        if response.get("type") == "accept":
            await write_frame(writer, {"type": "disconnect"})
            await read_frame(reader)
        writer.close()
        await writer.wait_closed()
        return response
    finally:
        listener.close()
        await listener.wait_closed()


def test_control_auth_accepts_an_identical_token() -> None:
    response = asyncio.run(_authenticate("same-token", "same-token"))
    assert response["type"] == "accept"
    assert response["udp_continuity"] is False
    assert response["udp_endpoint"]["ipv4"] == "127.0.0.1"


def test_server_closes_idle_unauthenticated_control_connection(monkeypatch) -> None:
    monkeypatch.setattr(server_module, "CONTROL_HELLO_TIMEOUT", 0.02)

    async def scenario() -> None:
        server = VpnServer(_server_config("test-token"))
        listener = await asyncio.start_server(server.handle_control, "127.0.0.1", 0)
        port = listener.sockets[0].getsockname()[1]
        try:
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            assert await asyncio.wait_for(reader.read(1), 1) == b""
            assert server.sessions_by_id == {}
            writer.close()
            await writer.wait_closed()
        finally:
            listener.close()
            await listener.wait_closed()

    asyncio.run(scenario())


def test_control_auth_rejects_a_different_token_before_session_setup() -> None:
    response = asyncio.run(_authenticate("server-token", "client-token"))
    assert response == {"type": "error", "message": "authentication failed"}


def test_server_echoes_existing_encrypted_udp_keepalive() -> None:
    async def scenario() -> None:
        server = VpnServer(_server_config("test-token"))
        keys = new_session_keys()
        session = ActiveSession(
            session_id=7,
            client_id="windows-client",
            client_vip=ipaddress.IPv4Address("10.8.0.2"),
            keys=keys,
            c2s_cipher=TunnelCipher(keys.c2s),
            s2c_cipher=TunnelCipher(keys.s2c),
        )
        server._add_session(session)

        class Transport:
            sent: tuple[bytes, tuple[str, int]] | None = None

            def sendto(self, data: bytes, address: tuple[str, int]) -> None:
                self.sent = (data, address)

        transport = Transport()
        server.udp_transport = transport
        probe = seal_packet(PACKET_TYPE_KEEPALIVE, 7, 1, b"", session.c2s_cipher)
        server.handle_udp_datagram(probe, ("192.0.2.10", 50000))

        assert session.last_udp_seen is not None
        assert transport.sent is not None
        reply, destination = transport.sent
        header, plaintext = open_packet(reply, session.s2c_cipher)
        assert destination == ("192.0.2.10", 50000)
        assert header.packet_type == PACKET_TYPE_KEEPALIVE
        assert plaintext == b""
        new_addr = ("192.0.2.11", 50001)
        for seq, addr in ((3, new_addr), (2, destination)):
            server.handle_udp_datagram(
                seal_packet(PACKET_TYPE_KEEPALIVE, 7, seq, b"", session.c2s_cipher), addr
            )
        assert session.client_addr == new_addr
        assert transport.sent[1] == new_addr

    asyncio.run(scenario())


@pytest.mark.parametrize("free_lower", [False, True])
def test_server_replaces_previous_session_with_same_client_id(free_lower) -> None:
    async def scenario() -> None:
        config = _server_config("test-token")
        config.max_clients = 2
        server = VpnServer(config)
        keys = new_session_keys()
        first = ActiveSession(7, "other", server.client_pool[0], keys,
                              TunnelCipher(keys.c2s), TunnelCipher(keys.s2c))
        server._add_session(first)
        listener = await asyncio.start_server(server.handle_control, "127.0.0.1", 0)
        port = listener.sockets[0].getsockname()[1]
        connections = []
        try:
            for _ in range(2):
                reader, writer = await asyncio.open_connection("127.0.0.1", port)
                connections.append((reader, writer))
                await write_frame(
                    writer,
                    {
                        "type": "hello",
                        "version": CONTROL_VERSION,
                        "token": "test-token",
                        "client_id": "same-installation",
                        "mtu": 1280,
                    },
                )
                response = await read_frame(reader)
                assert response["type"] == "accept"
                assert response["client_vip"] == "10.8.0.3/32"
                if free_lower:
                    server._remove_session(first)
            server._remove_session(first)
            assert len(server.sessions_by_id) == 1
            assert await asyncio.wait_for(connections[0][0].read(1), 1) == b""
            await write_frame(connections[1][1], {"type": "disconnect"})
            assert (await read_frame(connections[1][0]))["type"] == "disconnect"
        finally:
            for _, writer in connections:
                writer.close()
                await writer.wait_closed()
            listener.close()
            await listener.wait_closed()

    asyncio.run(scenario())


@pytest.mark.parametrize("scenario_name", ["legacy", "udp-only", "handover", "server-restart"])
def test_windows_recovers_udp_and_control_without_recreating_wintun(monkeypatch, tmp_path, scenario_name):
    """Real TLS and UDP loopback; no OS adapter, firewall or route mutations."""
    cert, key, fingerprint = generate_self_signed("localhost", 1)
    certfile, keyfile = tmp_path / "test.crt", tmp_path / "test.key"
    certfile.write_bytes(cert)
    keyfile.write_bytes(key)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(certfile, keyfile)
    ready_file = tmp_path / "ready"
    tun = Mock()

    async def idle_read():
        await asyncio.Future()

    tun.read_batch = idle_read
    tun.name = "test-wintun"
    create_tun = Mock(return_value=tun)
    monkeypatch.setattr(client_module, "platform", SimpleNamespace(system=lambda: "Windows"))
    monkeypatch.setattr(client_module, "create_tun", create_tun)
    monkeypatch.setattr(client_module, "require_windows_admin", lambda: None)
    monkeypatch.setattr(VpnClient, "_install_signal_handlers", lambda _: None)
    for method in ("setup", "verify", "repair", "cleanup"):
        monkeypatch.setattr(client_module.WindowsClientNetwork, method, Mock())
    monkeypatch.setattr(WindowsPublicGuard, "enable", Mock())
    monkeypatch.setattr(WindowsPublicGuard, "active", Mock(return_value=True))
    monkeypatch.setattr(WindowsPublicGuard, "disable", Mock())
    monkeypatch.setattr(client_module, "WINDOWS_UDP_INTERVAL", 0.02)
    monkeypatch.setattr(client_module, "WINDOWS_UDP_QUIET", 0.06)
    monkeypatch.setattr(client_module, "WINDOWS_UDP_PROBE_TIMEOUT", 0.06)
    monkeypatch.setattr(client_module, "UDP_PROBE_INTERVAL", 0.01)
    monkeypatch.setattr(client_module, "WINDOWS_UDP_REBIND_TIMEOUT", 0.3)
    if scenario_name == "legacy":
        monkeypatch.setattr(server_module, "UDP_CONTINUITY", "not-supported")

    async def until(predicate):
        while not predicate():
            await asyncio.sleep(0.01)

    async def scenario():
        server = VpnServer(_server_config("local-test-only"))
        server.udp_transport, _ = await client_module.create_udp_endpoint(
            lambda: server_module.ServerUdpProtocol(server), ("127.0.0.1", 0)
        )
        server.config.udp_port = server.udp_transport.get_extra_info("sockname")[1]
        listener = await asyncio.start_server(server.handle_control, "127.0.0.1", 0, ssl=tls)
        ready = asyncio.Event()
        client = VpnClient(ClientConfig(
            server_host="127.0.0.1", control_port=listener.sockets[0].getsockname()[1],
            token=server.config.token, cert_fingerprint=fingerprint, client_id="test-install",
            tun_name=tun.name, mtu=1280, manage_dns=True, bypass_ips=[], stop_file=None,
            ready_file=str(ready_file), guard_data_dir=str(tmp_path), server_ip_override="127.0.0.1",
        ), on_ready=ready.set)
        task = asyncio.create_task(client.run())
        try:
            await asyncio.wait_for(ready.wait(), 5)
            ready.clear()
            original = client.session
            previous = server.sessions_by_id[original.session_id]
            blocked = previous.client_addr
            initial_seq = original.tx_seq
            handle = server.handle_udp_datagram
            recovered = asyncio.Event()

            def lose_old_port(data, addr):
                if addr != blocked:
                    handle(data, addr)
                    recovered.set()

            monkeypatch.setattr(server, "handle_udp_datagram", lose_old_port)
            await asyncio.wait_for(recovered.wait(), 4)
            async def wait_for_reply():
                while not ready_file.is_file():
                    await asyncio.sleep(0.01)

            await asyncio.wait_for(wait_for_reply(), 2)
            assert previous.client_addr != blocked
            assert client.session is original and original.tx_seq > initial_seq
            assert not ready.is_set() and ready_file.is_file()

            assert original.udp_continuity == (scenario_name != "legacy")
            if scenario_name in ("udp-only", "handover"):
                seq = original.replay.max_seq
                if scenario_name == "handover":
                    blocked = previous.client_addr
                previous.control_writer.transport.abort()
                await asyncio.wait_for(until(lambda: (
                    previous.control_writer is None and client._control_writer is None
                    and original.replay.max_seq > seq and previous.client_addr != blocked
                    and ready_file.is_file()
                )), 2)
                assert previous.client_addr != blocked
                server.tun_writer = Mock()
                packet = b"\x45\x00\x00\x14" + bytes(8) + original.packed_vip + bytes([1, 1, 1, 1])
                client._send_udp(PACKET_TYPE_DATA, packet)
                await asyncio.wait_for(until(lambda: server.tun_writer.offer.called), 2)
                server.tun_writer.offer.assert_called_once_with(packet)
                assert client.session is original and not ready.is_set() and ready_file.is_file()
                assert server.sessions_by_id[original.session_id] is previous
                WindowsPublicGuard.active.assert_not_called()
            else:
                for stale_mapping in (False, True):
                    ready.clear()
                    old = client.session
                    previous = server.sessions_by_id[old.session_id]
                    if stale_mapping:
                        blocked = previous.client_addr
                    if scenario_name == "server-restart":
                        server._remove_session(previous)
                    previous.control_writer.transport.abort()
                    await asyncio.wait_for(ready.wait(), 5)
                    assert ready_file.is_file()
                    assert client.session.session_id != old.session_id
                    assert client.session.keys != old.keys
                    assert set(server.sessions_by_id) == {client.session.session_id}
                    assert server.sessions_by_id[client.session.session_id].client_addr != blocked
                    assert client._last_udp_received is not None
                assert WindowsPublicGuard.active.call_count == 2
            create_tun.assert_called_once()
            tun.configure_client.assert_called_once()
            tun.close.assert_not_called()
            client.network.setup.assert_called_once()
            client.network.cleanup.assert_not_called()
            WindowsPublicGuard.enable.assert_called_once()
            client._stop.set()
            await asyncio.wait_for(task, 5)
            await asyncio.wait_for(until(lambda: not server.sessions_by_id), 2)
            assert not server.sessions_by_vip
        finally:
            client._stop.set()
            if not task.done():
                await asyncio.wait_for(task, 5)
            listener.close()
            await listener.wait_closed()
            server.udp_transport.close()
        assert not ready_file.exists()
        WindowsPublicGuard.disable.assert_not_called()
        tun.close.assert_called_once()

    asyncio.run(scenario())


@pytest.mark.parametrize("finish", ["no-udp", "stale", "explicit", "bad-frame"])
def test_only_unexpected_control_loss_with_live_udp_can_detach(finish):
    async def scenario():
        server = VpnServer(_server_config("test-token"))
        listener = await asyncio.start_server(server.handle_control, "127.0.0.1", 0)
        async with listener:
            reader, writer = await asyncio.open_connection("127.0.0.1", listener.sockets[0].getsockname()[1])
            await write_frame(writer, {
                "type": "hello", "version": CONTROL_VERSION, "token": "test-token",
                "capabilities": [UDP_CONTINUITY],
            })
            response = await read_frame(reader)
            session = server.sessions_by_id[response["session_id"]]
            if finish != "no-udp":
                session.last_udp_seen = time.monotonic() - (65 if finish == "stale" else 0)
            if finish in ("explicit", "bad-frame"):
                await write_frame(writer, {"type": "disconnect" if finish == "explicit" else "invalid"})
                await read_frame(reader)
            else:
                writer.write_eof()
            await asyncio.wait_for(reader.read(), 2)
            writer.close()
            await writer.wait_closed()
            assert not server.sessions_by_id and not server.sessions_by_vip

    asyncio.run(scenario())


def test_udp_disconnect_requires_negotiation_authentication_and_fresh_sequence():
    server = VpnServer(_server_config("test-token"))
    keys = new_session_keys()
    session = ActiveSession(7, "client", server.client_pool[0], keys,
                            TunnelCipher(keys.c2s), TunnelCipher(keys.s2c))
    server._add_session(session)
    addr = ("127.0.0.1", 9000)

    def leave(seq, body=b""):
        return seal_packet(PACKET_TYPE_DISCONNECT, 7, seq, body, session.c2s_cipher)

    server.handle_udp_datagram(leave(1), addr)
    assert server.sessions_by_id[7] is session
    session.udp_continuity = True
    assert session.replay.accept(2)
    server.handle_udp_datagram(leave(2), addr)
    server.handle_udp_datagram(leave(3, b"invalid"), addr)
    server.handle_udp_datagram(leave(4)[:-1], addr)
    assert server.sessions_by_id[7] is session
    server.handle_udp_datagram(leave(4), addr)
    assert not server.sessions_by_id and not server.sessions_by_vip


def test_detached_udp_expiry_is_enforced_between_timer_ticks():
    server = VpnServer(_server_config("test-token"))
    keys = new_session_keys()
    session = ActiveSession(7, "client", server.client_pool[0], keys,
                            TunnelCipher(keys.c2s), TunnelCipher(keys.s2c), udp_continuity=True)
    server._add_session(session)
    session.last_udp_seen = session.last_seen = time.monotonic() - 61
    server.handle_udp_datagram(
        seal_packet(PACKET_TYPE_KEEPALIVE, 7, 1, b"", session.c2s_cipher), ("127.0.0.1", 9000)
    )
    assert not server.sessions_by_id and not server.sessions_by_vip
