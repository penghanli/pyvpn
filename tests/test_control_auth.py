from __future__ import annotations

import asyncio
import ipaddress
import ssl
from types import SimpleNamespace
from unittest.mock import Mock

from pyvpn import client as client_module
from pyvpn import server as server_module

from pyvpn.cert import generate_self_signed
from pyvpn.client import ClientConfig, VpnClient
from pyvpn.constants import CONTROL_VERSION
from pyvpn.framing import read_frame, write_frame
from pyvpn.constants import PACKET_TYPE_KEEPALIVE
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

    asyncio.run(scenario())


def test_server_replaces_previous_session_with_same_client_id() -> None:
    async def scenario() -> None:
        config = _server_config("test-token")
        config.max_clients = 1
        server = VpnServer(config)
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


def test_windows_recovers_udp_and_control_without_recreating_wintun(monkeypatch, tmp_path):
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

            previous.control_writer.transport.abort()
            await asyncio.wait_for(ready.wait(), 5)
            assert ready_file.is_file()
            assert client.session.session_id != original.session_id
            assert client.session.keys != original.keys
            assert set(server.sessions_by_id) == {client.session.session_id}
            assert client._last_udp_received is not None

            # Another TCP loss just after recovery, this time with a stale UDP mapping.
            ready.clear()
            second = client.session
            previous = server.sessions_by_id[second.session_id]
            blocked = previous.client_addr
            previous.control_writer.transport.abort()
            await asyncio.wait_for(ready.wait(), 5)
            assert ready_file.is_file()
            assert client.session.keys != second.keys
            assert set(server.sessions_by_id) == {client.session.session_id}
            assert server.sessions_by_id[client.session.session_id].client_addr != blocked
            assert client._last_udp_received is not None
            create_tun.assert_called_once()
            tun.configure_client.assert_called_once()
            tun.close.assert_not_called()
            client.network.setup.assert_called_once()
            client.network.cleanup.assert_not_called()
            WindowsPublicGuard.enable.assert_called_once()
            assert WindowsPublicGuard.active.call_count == 2
        finally:
            client._stop.set()
            await asyncio.wait_for(task, 5)
            listener.close()
            await listener.wait_closed()
            server.udp_transport.close()
        assert not ready_file.exists()
        WindowsPublicGuard.disable.assert_not_called()
        tun.close.assert_called_once()

    asyncio.run(scenario())
