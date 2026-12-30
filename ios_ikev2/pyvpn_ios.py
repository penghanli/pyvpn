#!/usr/bin/python3 -I
"""Standalone native iOS IKEv2 gateway. Requires a dedicated strongSwan instance."""

import argparse
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import platform
import plistlib
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import uuid


ROOT = Path("/var/lib/pyvpn-ios")
PROFILES = ROOT / "profiles"
STATE = ROOT / "gateway.json"
BIN = Path("/usr/local/sbin/pyvpn-ios")
SWAN = Path("/etc/swanctl")
CONF = SWAN / "conf.d/pyvpn-ios.conf"
CA = SWAN / "x509ca/pyvpn-ios-ca.pem"
SERVER = SWAN / "x509/pyvpn-ios.pem"
KEY = SWAN / "private/pyvpn-ios.pem"
COMPACT = "pyvpn-ios-compact.pem"
DROPIN = Path("/etc/systemd/system/strongswan.service.d/pyvpn-ios.conf")
SERVICE = "strongswan.service"
PACKAGES = (
    "charon-systemd", "strongswan-swanctl", "libstrongswan-standard-plugins",
    "iproute2", "iptables", "openssl",
)


def run(*args, data=None, check=True):
    result = subprocess.run(args, input=data, capture_output=True)
    if check and result.returncode:
        sys.stderr.buffer.write(result.stderr)
        if args[0] == "swanctl":
            sys.stderr.buffer.write(result.stdout)
        result.check_returncode()
    return result


def write(path, data, mode=0o600):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as tmp:
        tmp.write(data if isinstance(data, bytes) else data.encode())
        os.chmod(tmp.name, mode)
    os.replace(tmp.name, path)


def check_name(name):
    if not re.fullmatch(r"[a-z][a-z0-9-]{0,30}", name):
        raise ValueError("Use a lowercase name like alice or bob-2 (max 31 characters).")


def init_ca(node):
    issuer = f"pyvpn IKE {node}"
    run("openssl", "req", "-new", "-x509", "-nodes", "-newkey", "rsa:3072",
        "-sha256", "-days", "3650", "-subj", "/CN=" + issuer,
        "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        "-keyout", ROOT / "ca.key", "-out", CA)


def issue(identity, key, cert, *, server=False, compact=False):
    san = ("DNS:" if server else "email:") + identity
    eku = "serverAuth" if server else "clientAuth"
    usage = "digitalSignature" if compact else "digitalSignature,keyEncipherment"
    with tempfile.TemporaryDirectory(dir=ROOT) as d:
        ext = Path(d) / "extensions"
        write(ext, f"""basicConstraints=critical,CA:FALSE
keyUsage=critical,{usage}
extendedKeyUsage={eku}
subjectAltName={san}
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid,issuer
""")
        key_type = ("ec", "-pkeyopt", "ec_paramgen_curve:prime256v1") if compact else ("rsa:2048",)
        key_args = ("-key", key) if key.exists() else ("-nodes", "-newkey", *key_type, "-keyout", key)
        req = run("openssl", "req", "-new", *key_args, "-subj", "/CN=" + identity).stdout
        run("openssl", "x509", "-req", "-sha256", "-days", "365", "-extfile", ext,
            "-set_serial", "0x" + secrets.token_hex(16), "-CA", CA,
            "-CAkey", ROOT / "ca.key", "-out", cert, data=req)
        run("openssl", "verify", "-CAfile", CA, cert)


def server_id(state):
    # The authenticated DNS SAN is independent of the numeric connection address.
    return f"gw-{state['node']}.ike.invalid"


def gateway_cert(state, *, compact=False, create=False):
    key = KEY.with_name(COMPACT) if compact else KEY
    target = SERVER.with_name(COMPACT) if compact else SERVER
    if not key.exists() and (not create or target.exists()):
        raise RuntimeError("Missing gateway key. Restore the original installation.")
    with tempfile.TemporaryDirectory(dir=ROOT) as d:
        cert = Path(d) / "server.pem"
        source = key if key.exists() else Path(d) / "server.key"
        issue(server_id(state), source, cert, server=True, compact=compact)
        run("openssl", "verify", "-purpose", "sslserver", "-verify_hostname",
            server_id(state), "-CAfile", CA, cert)
        if source != key:
            write(key, source.read_bytes())
        write(target, cert.read_bytes())


def renew_server(state):
    if state.get("compact_users"):
        gateway_cert(state, compact=True)
    gateway_cert(state)
    run("systemctl", "restart", SERVICE)
    print("Gateway certificate renewed. Existing client profiles remain valid.")


def payload(identifier, kind, label):
    return dict(PayloadIdentifier=identifier, PayloadType=kind, PayloadDisplayName=label,
                PayloadVersion=1, PayloadUUID=str(uuid.uuid4()).upper())


def profile(state, name, identity, p12):
    node, host = state["node"], state["host"]
    label = f"pyvpn {host} ({name})"
    prefix = f"net.pyvpn.ike.{node}.{name}"
    ca = payload(prefix + ".ca", "com.apple.security.root", f"pyvpn IKE {node}")
    ca["PayloadContent"] = run("openssl", "x509", "-in", CA, "-outform", "DER").stdout
    client = payload(prefix + ".client", "com.apple.security.pkcs12", name)
    client.update(PayloadContent=p12, KeyIsExtractable=False)
    vpn = payload(prefix + ".vpn", "com.apple.vpn.managed", label)
    sa = dict(EncryptionAlgorithm="AES-256", IntegrityAlgorithm="SHA2-256",
              DiffieHellmanGroup=14)
    vpn.update(UserDefinedName=label, VPNType="IKEv2", IPv4={"OverridePrimary": 1},
               IKEv2=dict(
                   RemoteAddress=host, RemoteIdentifier=server_id(state),
                   LocalIdentifier=identity, ServerCertificateCommonName=server_id(state),
                   ServerCertificateIssuerCommonName=f"pyvpn IKE {node}",
                   AuthenticationMethod="Certificate", CertificateType="RSA",
                   ExtendedAuthEnabled=0, PayloadCertificateUUID=client["PayloadUUID"],
                   DisableMOBIKE=0, DeadPeerDetectionRate="Medium", MTU=1280,
                   IncludeAllNetworks=1, EnablePFS=0,
                   IKESecurityAssociationParameters=sa, ChildSecurityAssociationParameters=sa,
               ))
    result = payload(prefix, "Configuration", label)
    result["PayloadContent"] = [ca, client, vpn]
    return plistlib.dumps(result)


def make_profile(state, name, identity, password):
    with tempfile.TemporaryDirectory(dir=ROOT) as d:
        key, cert = Path(d) / "user.key", Path(d) / "user.pem"
        issue(identity, key, cert)
        # iOS PKCS#12 import compatibility; the password is never in argv or the profile.
        p12 = run("openssl", "pkcs12", "-export", "-inkey", key, "-in", cert,
                  "-keypbe", "PBE-SHA1-3DES", "-certpbe", "PBE-SHA1-3DES",
                  "-macalg", "sha1", "-iter", "10000", "-passout", "stdin",
                  data=(password + "\n").encode()).stdout
    return profile(state, name, identity, p12)


def swan_config(state):
    connections = []
    compact = set(state.get("compact_users", []))
    for name, identity in sorted(state["users"].items()):
        check_name(name)
        connections.append(f"""
    pyvpn-ios-{name} {{
        version = 2
        pools = pyvpn-ios
        proposals = aes256-sha256-modp2048
        send_cert = always
        encap = yes
        mobike = yes
        fragmentation = yes
        dpd_delay = 30s
        unique = replace
        local {{
            auth = pubkey
            certs = {COMPACT if name in compact else SERVER.name}
            id = {server_id(state)}
        }}
        remote {{
            auth = pubkey
            id = {identity}
            cacerts = {CA.name}
        }}
        children {{
            ios-{name} {{
                local_ts = 0.0.0.0/0
                remote_ts = dynamic
                esp_proposals = aes256-sha256
                dpd_action = clear
            }}
        }}
    }}""")
    return f"""# Managed by pyvpn-ios. No wildcard client identity.
connections {{{''.join(connections)}
}}
pools {{
    pyvpn-ios {{
        addrs = {state['pool']}
        dns = 1.1.1.1, 9.9.9.9
    }}
}}
"""


def persist(state):
    write(STATE, json.dumps(state, indent=2) + "\n")
    write(CONF, swan_config(state))


def set_compact(state, names, enabled):
    unknown = set(names) - state["users"].keys()
    if unknown:
        raise ValueError("Unknown user: " + ", ".join(sorted(unknown)))
    current = set(state.get("compact_users", []))
    selected = current.union(names) if enabled else current.difference(names)
    if CONF.read_text() != swan_config(state):
        raise RuntimeError("Gateway configuration differs from saved state. Check it before switching.")
    if selected:
        cert = SERVER.with_name(COMPACT)
        if not cert.exists() or run("openssl", "x509", "-in", cert, "-noout",
                                    "-checkend", "0", check=False).returncode:
            gateway_cert(state, compact=True, create=True)
        if not KEY.is_file() or not KEY.with_name(COMPACT).is_file():
            raise RuntimeError("Missing gateway key. Restore the original installation.")
        # Load both identities together from the normal swanctl credential store.
        run("swanctl", "--load-creds", "--noprompt")
    updated = dict(state, compact_users=sorted(selected))
    try:
        persist(updated)
        run("swanctl", "--load-conns")
        active = run("swanctl", "--list-conns").stdout.decode()
        loaded = set(re.findall(r"^pyvpn-ios-([a-z0-9-]+):", active, re.MULTILINE))
        if loaded != state["users"].keys():
            raise RuntimeError("Unexpected IKEv2 connection list after reload.")
    except Exception:
        persist(state)
        run("swanctl", "--load-conns")
        raise
    state.update(updated)
    print("Compact gateway:", ", ".join(sorted(selected)) or "off")


def add(state, name):
    check_name(name)
    path = PROFILES / (name + ".mobileconfig")
    if name in state["users"] or name in state["pending"] or path.exists():
        raise ValueError("Name exists. Revoke it before issuing a replacement.")
    # Never recycle an IKE identity, even when a display name is reused.
    identity = f"{name}-{secrets.token_hex(12)}@{state['node']}.ike.invalid"
    password = secrets.token_urlsafe(18)
    blob = make_profile(state, name, identity, password)
    write(path, blob)
    state["users"][name] = identity
    try:
        persist(state)
        run("swanctl", "--load-conns")
    except Exception:
        del state["users"][name]
        path.unlink(missing_ok=True)
        persist(state)
        run("swanctl", "--load-conns", check=False)
        raise
    print(f"Profile: {path}\nSHA256: {hashlib.sha256(blob).hexdigest()}")
    print(f"Installation password (shown once, send separately): {password}")


def revoke(state, name):
    check_name(name)
    if name not in state["users"] and name not in state["pending"]:
        raise ValueError("Unknown user.")
    state["users"].pop(name, None)
    if name in state.get("compact_users", []):
        state["compact_users"].remove(name)
    if name not in state["pending"]:
        state["pending"].append(name)
    persist(state)
    (PROFILES / (name + ".mobileconfig")).unlink(missing_ok=True)
    # Remove the allowlist entry before terminating any live SA. A failed
    # reload stays pending and is retryable, never silently reported as revoked.
    run("swanctl", "--load-conns")
    conn = "pyvpn-ios-" + name
    if run("swanctl", "--list-sas", "--ike", conn).stdout.strip():
        run("swanctl", "--terminate", "--ike", conn, "--force", "--timeout", "10")
        if run("swanctl", "--list-sas", "--ike", conn).stdout.strip():
            raise RuntimeError("Session still active; retry revoke.")
    state["pending"].remove(name)
    persist(state)
    print("Revoked:", name)


def rules(state):
    pool, dev = state["pool"], state["dev"]
    # Ordered from highest to lowest priority. Never edit the pyvpn NAT table,
    # change chain policies, or allow traffic just because its source matches.
    yield "filter", "INPUT", f"-s {pool} -j DROP"
    yield "filter", "INPUT", f"-i {dev} -p udp -m multiport --dports 500,4500 -j ACCEPT"
    for dest in ("0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
                 "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16",
                 "198.18.0.0/15", "224.0.0.0/3"):
        yield "filter", "FORWARD", f"-s {pool} -d {dest} -j DROP"
    yield "filter", "FORWARD", f"-s {pool} -o {dev} -m policy --dir in --pol ipsec -j ACCEPT"
    yield "filter", "FORWARD", f"-s {pool} -j DROP"
    yield "filter", "FORWARD", (
        f"-d {pool} -m policy --dir out --pol ipsec "
        "-m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT"
    )
    yield "filter", "FORWARD", f"-d {pool} -j DROP"
    yield "nat", "POSTROUTING", f"-s {pool} -o {dev} -m policy --dir out --pol none -j MASQUERADE"


def network(state, up):
    # ExecStartPre/ExecStopPost run while charon is not serving clients.
    entries = list(rules(state))
    for table, chain, spec in reversed(entries):
        prefix = ["iptables", "-w", "5", "-t", table]
        rule = [chain, "-m", "comment", "--comment", "pyvpn-ios-v1", *spec.split()]
        present = run(*prefix, "-C", *rule, check=False).returncode == 0
        if up and not present:
            run(*prefix, "-I", *rule)
        if not up and present:
            run(*prefix, "-D", *rule)
    if up:
        forwarding = Path("/proc/sys/net/ipv4/ip_forward")
        if forwarding.read_text().strip() != "1":
            forwarding.write_text("1\n")


def select_pool(routes):
    occupied = [ipaddress.ip_network(r["dst"], strict=False) for r in routes
                if r.get("dst") not in (None, "default", "0.0.0.0/0")]
    for cidr in ("10.89.42.0/24", "172.27.241.0/24", "192.168.243.0/24"):
        if not any(ipaddress.ip_network(cidr).overlaps(net) for net in occupied):
            return cidr
    raise RuntimeError("No unused iOS subnet. Check ip -4 route show table all.")


def preflight(host):
    ip = ipaddress.IPv4Address(host)
    if not ip.is_global or ip.is_multicast:
        raise ValueError("Use the public IPv4 address of this VPS.")
    release = platform.freedesktop_os_release()
    if (release["ID"], release["VERSION_ID"]) not in {
        ("ubuntu", "22.04"), ("ubuntu", "24.04"), ("debian", "12"), ("debian", "13")
    } or not Path("/run/systemd/system").is_dir():
        raise RuntimeError("Use a systemd VPS with Ubuntu 22.04/24.04 or Debian 12/13.")
    for cmd in ("ip", "ss", "apt-get", "systemctl"):
        if not shutil.which(cmd):
            raise RuntimeError(f"Missing {cmd}; install iproute2 and systemd first.")
    if run("ss", "-H", "-uan", "sport = :500 or sport = :4500").stdout.strip():
        raise RuntimeError("UDP 500/4500 already in use; leaving existing VPNs untouched.")
    if run("ip", "xfrm", "state", "count").stdout.split()[-1] != b"0":
        raise RuntimeError("Active IPsec states found; refusing to share the IPsec stack.")
    if any(p.exists() for p in (SWAN, BIN, DROPIN, ROOT / "ca.key", Path("/etc/ipsec.conf"),
                                 Path("/etc/strongswan.conf"), Path("/usr/sbin/charon-systemd"))):
        raise RuntimeError("Existing IPsec installation or managed files detected. No overwrite.")
    routes = json.loads(run("ip", "-j", "-4", "route", "show", "table", "all").stdout)
    dev = json.loads(run("ip", "-j", "-4", "route", "get", "1.1.1.1").stdout)[0]["dev"]
    if not re.fullmatch(r"[A-Za-z0-9_.-]+", dev) or dev.startswith(("tun", "pyvpn", "lo")):
        raise ValueError("Default route is not a supported WAN interface.")
    return dict(node=secrets.token_hex(6), host=host, pool=select_pool(routes),
                dev=dev, users={}, pending=[])


def install(host):
    if STATE.exists():
        state = json.loads(STATE.read_text())
        if state["host"] != host:
            raise ValueError("Already installed for a different IPv4. No changes made.")
        if not all(p.is_file() for p in (KEY, CA, SERVER, ROOT / "ca.key", CONF, BIN, DROPIN)):
            raise RuntimeError("Incomplete installation. Refusing to overwrite existing credentials.")
        run("systemctl", "enable", "--now", SERVICE)
        print("Already installed. Credentials and profiles unchanged.")
        return
    state = preflight(host)
    env = dict(os.environ, DEBIAN_FRONTEND="noninteractive", NEEDRESTART_MODE="l")
    subprocess.run(["apt-get", "update"], env=env, check=True)
    subprocess.run(["apt-get", "install", "-y", "--no-install-recommends", "--no-remove",
                    *PACKAGES], env=env, check=True)
    # This is a new package; some distributions start it automatically.
    run("systemctl", "stop", SERVICE)
    if not re.search(r"^\s*include\s+conf\.d/\*\.conf\s*$",
                     (SWAN / "swanctl.conf").read_text(), re.MULTILINE):
        raise RuntimeError("Missing standard swanctl conf.d include.")
    for folder in (PROFILES, SWAN / "private", SWAN / "x509", SWAN / "x509ca"):
        folder.mkdir(parents=True, exist_ok=True)
    init_ca(state["node"])
    issue(server_id(state), KEY, SERVER, server=True)
    write(BIN, Path(__file__).read_text(), 0o755)
    persist(state)
    write(DROPIN, f"""[Unit]
Wants=network-online.target
After=network-online.target

[Service]
ExecStartPre={BIN} network-up
ExecStopPost={BIN} network-down
""", 0o644)
    run("systemctl", "daemon-reload")
    run("systemctl", "enable", "--now", SERVICE)
    run("swanctl", "--stats")
    print(f"IKEv2: {host} via {state['dev']}, pool {state['pool']}. Allow UDP 500 and 4500.")
    print("Next: sudo pyvpn-ios add alice")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="cmd", required=True)
    commands.add_parser("install").add_argument("host", help="VPS public IPv4")
    compact = commands.add_parser("compact", help="Select the smaller ECDSA gateway certificate by user")
    compact.add_argument("mode", choices=("on", "off"))
    compact.add_argument("names", nargs="+")
    for command in ("add", "revoke"):
        commands.add_parser(command).add_argument("name")
    for command in ("list", "status", "renew-server", "network-up", "network-down"):
        commands.add_parser(command)
    args = parser.parse_args()
    if sys.platform != "linux" or os.geteuid() != 0:
        raise RuntimeError("Run with sudo.")
    import fcntl

    os.umask(0o077)
    os.environ["PATH"] = "/usr/sbin:/usr/bin:/sbin:/bin"
    ROOT.mkdir(mode=0o700, exist_ok=True)
    if ROOT.is_symlink() or ROOT.stat().st_uid != 0 or ROOT.stat().st_mode & 0o077:
        raise RuntimeError(f"{ROOT} must be a private root-owned directory.")
    if args.cmd.startswith("network-"):
        network(json.loads(STATE.read_text()), args.cmd == "network-up")
        return
    with (ROOT / ".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if args.cmd == "install":
            install(args.host)
            return
        state = json.loads(STATE.read_text())
        if args.cmd == "add":
            add(state, args.name)
        elif args.cmd == "revoke":
            revoke(state, args.name)
        elif args.cmd == "compact":
            set_compact(state, args.names, args.mode == "on")
        elif args.cmd == "renew-server":
            renew_server(state)
        elif args.cmd == "list":
            for name in sorted(state["users"]):
                print(name, PROFILES / (name + ".mobileconfig"))
            for name in state["pending"]:
                print(name, "PENDING - run revoke again")
        elif args.cmd == "status":
            print(state["host"], state["pool"], "forwarding:",
                  Path("/proc/sys/net/ipv4/ip_forward").read_text().strip())
            print(run("openssl", "x509", "-in", SERVER, "-noout", "-enddate").stdout.decode())
            if state.get("compact_users"):
                print("Compact gateway:", ", ".join(state["compact_users"]))
                print(run("openssl", "x509", "-in", SERVER.with_name(COMPACT),
                          "-noout", "-enddate").stdout.decode())
            print(run("swanctl", "--list-sas").stdout.decode() or "No active IKEv2 sessions.")


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, ValueError, subprocess.CalledProcessError) as exc:
        sys.exit(f"pyvpn-ios: {exc}")
