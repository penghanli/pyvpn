import plistlib

import pytest

from ios.build_profile import build_profile


APP = "com.example.pyvpn"
EXTENSION = APP + ".PacketTunnel"
PIN = "sha256:" + "A1" * 32


def test_ios_profile_contains_only_vpn_settings():
    profile = plistlib.loads(build_profile(APP, EXTENSION, "192.0.2.1", 8443, PIN))
    assert profile["PayloadType"] == "Configuration"
    vpn, = profile["PayloadContent"]
    assert vpn["PayloadType"] == "com.apple.vpn.managed"
    assert vpn["VPNSubType"] == APP
    assert vpn["VPN"] == {
        "RemoteAddress": "192.0.2.1",
        "ProviderType": "packet-tunnel",
        "ProviderBundleIdentifier": EXTENSION,
    }
    assert vpn["VendorConfig"] == {
        "serverHost": "192.0.2.1", "controlPort": 8443, "certFingerprint": PIN.lower()
    }
    rotated = plistlib.loads(build_profile(APP, EXTENSION, "192.0.2.1", 8443, "sha256:" + "b" * 64))
    assert rotated["PayloadUUID"] == profile["PayloadUUID"] != vpn["PayloadUUID"]


@pytest.mark.parametrize("extension,host,port,pin", [
    ("com.example.other.extension", "192.0.2.1", 8443, PIN),
    (EXTENSION, "user:secret@192.0.2.1", 8443, PIN),
    (EXTENSION, "192.0.2.1", 65536, PIN),
    (EXTENSION, "192.0.2.1", 8443, "not-a-fingerprint"),
])
def test_ios_profile_rejects_invalid_settings(extension, host, port, pin):
    with pytest.raises(ValueError):
        build_profile(APP, extension, host, port, pin)
