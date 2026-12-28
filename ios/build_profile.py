"""Build an unsigned VPN settings profile for a separately signed iOS app."""

import argparse
import ipaddress
import plistlib
import re
import uuid
from pathlib import Path


def build_profile(
    app_id: str, extension_id: str, host: str, port: int, fingerprint: str
) -> bytes:
    for identifier in (app_id, extension_id):
        if not re.fullmatch(r"[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+", identifier):
            raise ValueError("invalid bundle identifier")
    if not extension_id.startswith(app_id + "."):
        raise ValueError("the extension ID must start with the containing app ID and a dot")
    address = str(ipaddress.IPv4Address(host))
    if not 1 <= port <= 65535:
        raise ValueError("invalid control port")
    if not re.fullmatch(r"sha256:[0-9a-fA-F]{64}", fingerprint):
        raise ValueError("expected the server certificate fingerprint: sha256: plus 64 hex digits")

    # Stable identifiers allow a managed profile update when the certificate rotates.
    profile_id = f"{app_id}.node.{address}.{port}"

    def payload(kind: str, identifier: str) -> dict:
        return {
            "PayloadType": kind,
            "PayloadIdentifier": identifier,
            "PayloadUUID": str(uuid.uuid5(uuid.NAMESPACE_URL, identifier)).upper(),
            "PayloadVersion": 1,
            "PayloadDisplayName": f"pyvpn {address}:{port}",
        }

    vpn = payload("com.apple.vpn.managed", profile_id + ".vpn")
    vpn.update(
        UserDefinedName=f"pyvpn {address}:{port}",
        VPNType="VPN",
        VPNSubType=app_id,
        VPN={
            "RemoteAddress": address,
            "ProviderType": "packet-tunnel",
            "ProviderBundleIdentifier": extension_id,
        },
        VendorConfig={
            "serverHost": address,
            "controlPort": port,
            "certFingerprint": fingerprint.lower(),
        },
    )
    profile = payload("Configuration", profile_id)
    profile["PayloadContent"] = [vpn]
    return plistlib.dumps(profile)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--app-id", required=True)
    parser.add_argument("--extension-id", required=True)
    parser.add_argument("--host", required=True, help="Server IPv4 address")
    parser.add_argument("--port", type=int, default=8443)
    parser.add_argument("--fingerprint", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        data = build_profile(args.app_id, args.extension_id, args.host, args.port, args.fingerprint)
        with args.output.open("xb") as output:
            output.write(data)
    except (ValueError, OSError) as exc:
        parser.error(str(exc))
    print(f"Unsigned settings only: {args.output}. Requires a separate signed app and extension.")


if __name__ == "__main__":
    main()
