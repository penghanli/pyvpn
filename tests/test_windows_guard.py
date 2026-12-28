from __future__ import annotations

import ipaddress
import json
import os
import subprocess
from pathlib import Path

import pytest

from pyvpn import windows_guard
from pyvpn.errors import PlatformError


def _matches(address: str, ranges: list[str]) -> bool:
    ip = ipaddress.ip_address(address)
    for value in ranges:
        first, _, last = value.partition("-")
        if ipaddress.ip_address(first) <= ip <= ipaddress.ip_address(last or first):
            return True
    return False


def test_public_guard_blocks_public_destinations_but_keeps_server_and_lan() -> None:
    blocked_v4 = windows_guard._blocked_ranges(
        4, [*windows_guard._LOCAL_V4, "203.0.113.10/32"]
    )
    blocked_v6 = windows_guard._blocked_ranges(6, list(windows_guard._LOCAL_V6))

    assert _matches("8.8.8.8", blocked_v4)
    assert _matches("203.0.113.11", blocked_v4)
    assert not _matches("203.0.113.10", blocked_v4)
    assert not _matches("192.168.1.1", blocked_v4)
    assert not _matches("255.255.255.255", blocked_v4)
    assert _matches("2606:4700:4700::1111", blocked_v6)
    assert _matches("::2", blocked_v6)
    assert _matches("fe00::", blocked_v6)
    assert _matches("fec0::", blocked_v6)
    assert not _matches("::1", blocked_v6)
    assert not _matches("fd00::25", blocked_v6)
    assert not _matches("fe80::1", blocked_v6)
    assert not _matches("ff02::1", blocked_v6)


def test_public_guard_local_address_filter_excludes_only_tunnel_vip() -> None:
    physical_sources = windows_guard._blocked_ranges(4, ["10.8.0.2/32"])
    assert _matches("192.168.1.20", physical_sources)
    assert _matches("10.8.0.3", physical_sources)
    assert not _matches("10.8.0.2", physical_sources)


@pytest.mark.parametrize(
    "version,exceptions",
    [
        (4, [*windows_guard._LOCAL_V4, "192.168.0.2", "203.0.113.10", "203.0.113.12", "203.0.113.10"]),
        (4, ["10.8.0.2"]),
        (6, list(windows_guard._LOCAL_V6)),
    ],
)
def test_guard_ranges_are_exact_at_every_boundary(version, exceptions):
    blocked = windows_guard._blocked_ranges(version, exceptions)
    allowed = [ipaddress.ip_network(item) for item in exceptions]
    address = ipaddress.IPv4Address if version == 4 else ipaddress.IPv6Address
    maximum = (1 << address(0).max_prefixlen) - 1
    boundaries = {1, maximum}
    for network in allowed:
        boundaries.update((int(network.network_address), int(network.broadcast_address)))
    for value in blocked:
        first, _, last = value.partition("-")
        boundaries.update((int(address(first)), int(address(last or first))))
    for boundary in boundaries:
        for candidate in (boundary - 1, boundary, boundary + 1):
            if 1 <= candidate <= maximum:
                ip = address(candidate)
                assert _matches(str(ip), blocked) == (not any(ip in net for net in allowed))


def test_public_guard_installs_new_rules_before_removing_old_ones(
    monkeypatch, tmp_path: Path
) -> None:
    scripts: list[str] = []

    def fake_run(script: str, *, timeout: float = 30) -> subprocess.CompletedProcess[str]:
        scripts.append(script)
        return subprocess.CompletedProcess([], 0, "", "")

    monkeypatch.setattr(windows_guard, "run_powershell", fake_run)
    guard = windows_guard.WindowsPublicGuard(tmp_path)
    guard.enable(["203.0.113.10", "203.0.113.11"], "10.8.0.2")

    script = scripts[0]
    assert script.count("New-NetFirewallRule -Name") == 2
    assert script.index("New-NetFirewallRule -Name") < script.index("Where-Object { $names -notcontains $_.Name }")
    assert "-PolicyStore ActiveStore" in script
    assert "Get-NetFirewallProfile -PolicyStore ActiveStore" in script
    assert "$_.Direction -ne 'Outbound'" in script
    assert script.index("$replacementActive = $true") < script.index("Remove-NetFirewallRule")
    assert "if (-not $replacementActive)" in script
    assert "-InterfaceType" not in script
    assert "-LocalAddress @(" in script
    assert "-RemotePort 53" not in script
    assert "10.8.0.2/32" not in script
    assert guard.prefix in script
    assert "203.0.113.10/32" not in script
    assert "203.0.113.11/32" not in script


def test_public_guard_status_requires_effective_rule_pair_and_profiles(
    monkeypatch, tmp_path: Path
) -> None:
    guard = windows_guard.WindowsPublicGuard(tmp_path)
    name = f"{guard.prefix}generation"
    state = {
        "present": 2,
        "profilesOk": True,
        "effective": [
            {"name": name + "-v4", "enabled": True, "block": True},
            {"name": name + "-v6", "enabled": True, "block": True},
        ],
    }

    def fake_run(_script: str, *, timeout: float = 30) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess([], 0, json.dumps(state), "")

    monkeypatch.setattr(windows_guard, "run_powershell", fake_run)
    assert guard.status() == "active"
    state["effective"].pop()
    assert guard.status() == "invalid"
    state["effective"].append(
        {"name": name + "-v6", "enabled": True, "block": True}
    )
    state["profilesOk"] = False
    assert guard.status() == "invalid"
    state["present"] = 0
    assert guard.status() == "absent"


def test_public_guard_rejects_invalid_server_ip(tmp_path: Path) -> None:
    guard = windows_guard.WindowsPublicGuard(tmp_path)
    with pytest.raises(PlatformError, match="requires IPv4"):
        guard.enable(["vpn.example.com"])


@pytest.fixture
def guard_scripts(monkeypatch, tmp_path: Path):
    scripts: list[str] = []

    def capture(script: str, **_kwargs) -> subprocess.CompletedProcess[str]:
        scripts.append(script)
        return subprocess.CompletedProcess(
            [], 0, '{"present":0,"profilesOk":true,"effective":[]}', ""
        )

    monkeypatch.setattr(windows_guard, "run_powershell", capture)
    guard = windows_guard.WindowsPublicGuard(tmp_path)
    guard.enable(["203.0.113.10"])
    guard.enable(["203.0.113.10", "203.0.113.12"], "10.8.0.2")
    guard.disable()
    assert guard.status() == "absent"
    return scripts


def _rule_commands(scripts):
    return [
        line.strip() for script in scripts for line in script.splitlines()
        if line.strip().startswith("New-NetFirewallRule -Name")
    ]


def test_guard_uses_windows_ranges_before_and_after_authentication(guard_scripts):
    initial_v4, initial_v6, connected_v4, connected_v6 = _rule_commands(guard_scripts)
    for command in (initial_v4, initial_v6, connected_v4, connected_v6):
        assert "/" not in command
        assert "-RemoteAddress @('Any')" not in command
    for command in (initial_v4, initial_v6, connected_v6):
        assert "-LocalAddress @('Any')" in command
    assert "-LocalAddress @('0.0.0.1-10.8.0.1','10.8.0.3-255.255.255.255')" in connected_v4
    assert "'203.0.113.11'" in connected_v4


@pytest.mark.skipif(os.name != "nt", reason="requires Windows PowerShell")
def test_public_guard_powershell_parses(guard_scripts) -> None:
    parser = (
        "$tokens=$null;$errors=$null;"
        "[System.Management.Automation.Language.Parser]::ParseInput("
        "[Console]::In.ReadToEnd(),[ref]$tokens,[ref]$errors)|Out-Null;"
        "if($errors.Count){$errors|ForEach-Object{$_.Message};exit 1}"
    )
    for script in guard_scripts:
        result = subprocess.run(
            ["powershell.exe", "-NoProfile", "-Command", parser],
            input=script,
            text=True,
            capture_output=True,
            check=False,
        )
        assert result.returncode == 0, result.stderr or result.stdout
    for line in _rule_commands(guard_scripts):
        result = subprocess.run(
            ["powershell.exe", "-NoProfile", "-Command", line.replace("| Out-Null", "-WhatIf")],
            text=True,
            capture_output=True,
            check=False,
        )
        assert result.returncode == 0, result.stderr or result.stdout


@pytest.mark.skipif(
    os.name != "nt" or os.environ.get("PYVPN_CI_FIREWALL_TEST") != "1"
    or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted",
    reason="requires an isolated, administrator-owned GitHub Windows runner",
)
def test_windows_firewall_accepts_disabled_guard_rules(guard_scripts):
    # -WhatIf parses parameters but skips address validation in the firewall provider.
    from pyvpn.system import run_powershell

    commands = _rule_commands(guard_scripts)
    assert len(commands) == 4
    disabled = [
        cmd.replace("New-NetFirewallRule -Name", "New-NetFirewallRule -Enabled False -Name", 1)
        for cmd in commands
    ]
    names = [cmd.split("'")[1] for cmd in commands]
    assert len(set(names)) == 4 and all(name.startswith("pyvpn-public-guard-") for name in names)
    script = f"""
$ErrorActionPreference = 'Stop'
$names = {windows_guard._ps_array(names)}
try {{
    {chr(10).join(disabled)}
    $rules = @(Get-NetFirewallRule -Name $names -PolicyStore PersistentStore)
    if ($rules.Count -ne 4 -or @($rules | Where-Object {{ $_.Enabled -ne 'False' }}).Count) {{
        throw 'Expected four disabled guard rules'
    }}
    $filters = @($rules | Get-NetFirewallAddressFilter)
    if ($filters.Count -ne 4 -or @($filters | Where-Object {{ $_.RemoteAddress -contains 'Any' }}).Count) {{
        throw 'Guard remote addresses missing'
    }}
}} finally {{
    Get-NetFirewallRule -Name $names -PolicyStore PersistentStore -ErrorAction SilentlyContinue |
        Remove-NetFirewallRule -ErrorAction Stop
}}
"""
    run_powershell(script, timeout=60)
