import subprocess

import pytest

from pyvpn import routes


def _completed(stdout: str = ""):
    return subprocess.CompletedProcess([], 0, stdout=stdout, stderr="")


def test_macos_client_routes_split_default_via_tunnel_gateway(monkeypatch):
    commands = []

    def fake_run(args, *, check=True, input_text=None):
        commands.append(list(args))
        if args == ["route", "-n", "get", "default"]:
            return _completed(
                """
   route to: default
destination: default
    gateway: 192.168.1.1
  interface: en0
"""
            )
        if args == ["route", "-n", "get", "1.1.1.1"]:
            return _completed(
                """
   route to: 1.1.1.1
destination: 0.0.0.0
    gateway: 10.8.0.1
  interface: utun7
"""
            )
        if args == ["route", "-n", "get", "129.0.0.1"]:
            return _completed(
                """
   route to: 129.0.0.1
destination: 128.0.0.0
    gateway: 10.8.0.1
  interface: utun7
"""
            )
        if args == ["route", "-n", "get", "51.79.147.199"]:
            return _completed(
                """
   route to: 51.79.147.199
destination: 51.79.147.199
    gateway: 192.168.1.1
  interface: en0
"""
            )
        return _completed()

    monkeypatch.setattr(routes, "run", fake_run)

    network = routes.MacClientNetwork(
        tun_name="utun7",
        server_ips=["51.79.147.199"],
        gateway="10.8.0.1",
        dns="1.1.1.1",
        manage_dns=False,
    )
    network.setup()

    assert [
        "route",
        "-n",
        "add",
        "-net",
        "0.0.0.0",
        "-netmask",
        "128.0.0.0",
        "10.8.0.1",
    ] in commands
    assert [
        "route",
        "-n",
        "add",
        "-net",
        "128.0.0.0",
        "-netmask",
        "128.0.0.0",
        "10.8.0.1",
    ] in commands


def test_macos_cleanup_only_removes_routes_created_by_this_session(monkeypatch):
    commands = []

    def fake_run(args, *, check=True):
        commands.append(args)
        if "-host" in args or args[4] == "128.0.0.0":
            return _completed("File exists")
        return _completed()

    monkeypatch.setattr(routes, "_mac_default_route", lambda: routes.RouteInfo("192.0.2.1", "en0", None))
    monkeypatch.setattr(routes, "run", fake_run)
    network = routes.MacClientNetwork("utun7", ["192.0.2.9"], "10.8.0.1", "1.1.1.1")
    with pytest.raises(routes.PlatformError, match="split route"):
        network.setup()
    network.cleanup()
    assert [cmd for cmd in commands if "delete" in cmd] == [
        ["route", "-n", "delete", "-net", "0.0.0.0", "-netmask", "128.0.0.0"]
    ]


def test_dns_restore_preserves_backup_on_failure(monkeypatch, tmp_path):
    path = tmp_path / "dns.json"
    path.write_text('{"service": "Wi-Fi", "dns": ["192.0.2.1"]}', encoding="utf-8")

    def fail(args):
        raise routes.PlatformError("restore failed")

    monkeypatch.setattr(routes, "run", fail)
    manager = routes.MacDnsManager("en0", "1.1.1.1", state_path=path)
    with pytest.raises(routes.PlatformError):
        manager.cleanup()
    assert path.exists()
    commands = []
    monkeypatch.setattr(routes, "run", commands.append)
    manager.cleanup()
    assert commands == [["networksetup", "-setdnsservers", "Wi-Fi", "192.0.2.1"]]
    assert not path.exists()
