from __future__ import annotations

import asyncio
import io
from unittest.mock import Mock

import pytest

from pyvpn import macos_session, macos_worker
from pyvpn.errors import AuthenticationError, TunnelUnavailableError
from pyvpn.framing import decode_frame_bytes, encode_frame
from pyvpn.profiles import ServerProfile, add_profile, selected_profile


def profile(name="first"):
    return ServerProfile(name, "127.0.0.1", 8443, "only-a-fixture", "sha256:" + "a" * 64)


class Sink:
    def __init__(self):
        self.messages = []
        self.ready = asyncio.Event()

    def write(self, data):
        message = decode_frame_bytes(data)
        self.messages.append(message)
        if message["state"] in ("connected", "reconnecting"):
            self.ready.set()

    async def drain(self):
        pass


def test_worker_limits_profile_to_network_settings():
    data = profile().to_dict()
    data.update(tun_name="utun9", stop_file="/tmp/file", dns_state_file="/tmp/dns", bypass_ips=["192.0.2.1"])
    config = macos_worker._config(ServerProfile.from_dict("current", data))
    assert config.tun_name == "auto"
    assert config.dns_state_file == str(macos_worker.STATE_DIR / "dns.json")
    assert config.stop_file is None
    assert config.bypass_ips == ["192.0.2.1"]
    data["bypass_ips"] = ["not-an-address"]
    with pytest.raises(ValueError):
        macos_worker._config(ServerProfile.from_dict("current", data))


@pytest.mark.parametrize("crash", [False, True])
def test_retry_until_ready_and_wait_for_cleanup_on_gui_exit(monkeypatch, crash):
    attempts = []
    cleaned = []

    class Client:
        def __init__(self, config, *, on_ready):
            attempts.append(config.client_id)
            self.on_ready = on_ready

        async def run(self):
            if len(attempts) == 1:
                raise TunnelUnavailableError("UDP timeout")
            self.on_ready()
            try:
                await asyncio.Event().wait()
            finally:
                await asyncio.sleep(0)
                cleaned.append(True)

    async def exercise():
        reader = asyncio.StreamReader()
        reader.feed_data(encode_frame(profile().to_dict()))
        writer = Sink()
        task = asyncio.create_task(macos_worker._session(reader, writer))
        while not any(m["state"] == "connected" for m in writer.messages):
            await asyncio.sleep(0)
        if crash:
            reader.feed_eof()
        else:
            reader.feed_data(b"S")
        await task
        assert [m["state"] for m in writer.messages] == [
            "connecting", "reconnecting", "connecting", "connected",
        ]
        assert attempts[0] == attempts[1]
        assert cleaned == [True]

    monkeypatch.setattr(macos_worker, "VpnClient", Client)
    monkeypatch.setattr(macos_worker, "CLI_RECONNECT_DELAYS", (0,))
    asyncio.run(asyncio.wait_for(exercise(), 3))


def test_disconnect_during_retry_delay(monkeypatch):
    class Unavailable:
        def __init__(self, config, *, on_ready):
            pass

        async def run(self):
            raise ConnectionRefusedError

    async def exercise():
        reader = asyncio.StreamReader()
        reader.feed_data(encode_frame(profile().to_dict()))
        writer = Sink()
        task = asyncio.create_task(macos_worker._session(reader, writer))
        await writer.ready.wait()
        reader.feed_eof()
        await task
        assert writer.messages[-1]["state"] == "reconnecting"

    monkeypatch.setattr(macos_worker, "VpnClient", Unavailable)
    monkeypatch.setattr(macos_worker, "CLI_RECONNECT_DELAYS", (30,))
    asyncio.run(asyncio.wait_for(exercise(), 3))


def test_auth_failures_do_not_retry_or_echo_tokens(monkeypatch):
    class Rejected:
        def __init__(self, config, *, on_ready):
            self.config = config

        async def run(self):
            raise AuthenticationError(self.config.token)

    async def exercise():
        writer = Sink()
        with pytest.raises(AuthenticationError) as result:
            await macos_worker._run_client(macos_worker._config(profile()), writer)
        assert profile().token not in macos_worker._reason(result.value)
        assert writer.messages == [{"state": "connecting"}]

    monkeypatch.setattr(macos_worker, "VpnClient", Rejected)
    asyncio.run(asyncio.wait_for(exercise(), 3))


def test_cancel_authorization_never_sends_profile(monkeypatch):
    proc = Mock(stderr=io.BytesIO(b"User canceled. (-128)"))
    proc.poll.return_value = 1
    monkeypatch.setattr(macos_session, "_launch", lambda path: proc)
    session = macos_session.MacSession(profile())
    listener = Mock()
    session._authorize(listener, "/tmp/test-socket")
    listener.accept.assert_not_called()
    assert session.events.get_nowait() == ("cancelled", "")


def test_administrator_command_only_receives_bundle_and_private_socket(monkeypatch):
    popen = Mock()
    monkeypatch.setattr(macos_session.subprocess, "Popen", popen)
    monkeypatch.setattr(macos_session.sys, "platform", "darwin")
    monkeypatch.setattr(macos_session.sys, "frozen", True, raising=False)
    path = "/tmp/a b'c"
    macos_session._launch(path)
    command = popen.call_args.args[0]
    assert command[-2:] == [macos_session.sys.executable, path]
    assert path not in macos_session.AUTHORIZE
    assert "quoted form" in macos_session.AUTHORIZE
    assert profile().token not in str(popen.call_args)


def test_switch_waits_for_old_worker_before_connecting(monkeypatch, tmp_path):
    gui = pytest.importorskip("pyvpn.macos_gui")
    app = gui.PyVpnMacApp.__new__(gui.PyVpnMacApp)
    app.paths = gui.MacPaths(tmp_path, tmp_path / "client.log")
    app.root = Mock()
    app.session = macos_session.MacSession(profile())
    app.pending_reconnect = app.close_after_stop = False
    app.connection_state = "connected"
    app._refresh_profiles = Mock()
    app._refresh_process_state = Mock()
    app._selected_server_id = lambda: "second"
    for name in ("first", "second"):
        add_profile(app.paths.profiles, profile(name), make_active=name == "first")
    start = Mock()
    monkeypatch.setattr(macos_session.MacSession, "start", start)
    app.switch_node()
    app._poll_process()
    assert selected_profile(app.paths.profiles).server_id == "second"
    assert app.session.stop.is_set()
    start.assert_not_called()
    app.session.events.put(("done", ""))
    app._poll_process()
    assert app.session.profile.server_id == "second"
    start.assert_called_once()
    app._on_close()
    app.session.events.put(("done", ""))
    app._poll_process()
    app.root.destroy.assert_called_once()
    start.assert_called_once()
