#!/usr/bin/python3 -I
"""Standalone Shadowrocket-compatible listener for a pyvpn VPS (Debian 12)."""

import argparse
import base64
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import platform
import re
import secrets
import subprocess
import sys
import tarfile
import tempfile
import time
from urllib.parse import quote
from urllib.request import urlopen


ROOT = Path("/etc/pyvpn-shadowrocket")
BIN = Path("/usr/local/sbin/pyvpn-shadowrocket")
SERVER = Path("/usr/local/lib/pyvpn-shadowrocket/ssserver")
UNIT = Path("/etc/systemd/system/pyvpn-shadowrocket@.service")
VERSION = "v1.25.0"
DIGESTS = {
    "x86_64": "8439bf43c324b0fc273e663d0b1f8926fd8f666cbd1e0fd59b35096f0e778e92",
    "aarch64": "2c24915b56a05effdab5898848bacfbcb625bc277b18febafc7a3aa45f87f3b0",
}
BLOCK = (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16",
    "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/3",
)
SERVICE = f"""[Unit]
Description=pyvpn Shadowrocket endpoint %i
After=network-online.target
Wants=network-online.target

[Service]
DynamicUser=yes
LoadCredential=server.json:{ROOT}/%i.json
LoadCredential=block.acl:{ROOT}/block.acl
ExecStart={SERVER} -c %d/server.json --acl %d/block.acl
Restart=on-failure
RestartSec=3s
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
CapabilityBoundingSet=
RestrictAddressFamilies=AF_INET AF_UNIX
IPAddressDeny={' '.join(BLOCK)} ::/0
LimitCORE=0
Environment=RUST_LOG=error

[Install]
WantedBy=multi-user.target
"""


def run(*args):
    return subprocess.run(args, check=True, text=True, stdout=subprocess.PIPE).stdout


def write(path, data, mode=0o600):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as tmp:
        tmp.write(data if isinstance(data, bytes) else data.encode())
        os.chmod(tmp.name, mode)
    os.replace(tmp.name, path)


def download(arch):
    name = f"shadowsocks-{VERSION}.{arch}-unknown-linux-musl.tar.xz"
    url = f"https://github.com/shadowsocks/shadowsocks-rust/releases/download/{VERSION}/{name}"
    with tempfile.TemporaryFile() as tmp:
        with urlopen(url, timeout=45) as res:
            while chunk := res.read(256 * 1024):
                if tmp.tell() + len(chunk) > 40 * 1024 * 1024:
                    raise ValueError("Unexpected archive size")
                tmp.write(chunk)
        tmp.seek(0)
        if hashlib.file_digest(tmp, "sha256").hexdigest() != DIGESTS[arch]:
            raise ValueError("Release checksum mismatch")
        tmp.seek(0)
        with tarfile.open(fileobj=tmp, mode="r:xz") as archive:
            for item in archive:
                if item.isfile() and Path(item.name).name == "ssserver":
                    return archive.extractfile(item).read()
    raise ValueError("Missing ssserver")


def outbound_acl(address):
    # ssserver matches IPv4-mapped IPv6 too. Only systemd should reject ::/0.
    return "\n".join(("[outbound_block_list]", *BLOCK, str(address), ""))


def install(host):
    address = ipaddress.IPv4Address(host)
    if not address.is_global or address.is_multicast:
        raise ValueError("Use the VPS public IPv4")
    if any(p.exists() or p.is_symlink() for p in (BIN, SERVER.parent, UNIT, ROOT / "host", ROOT / "block.acl")):
        raise ValueError("Already installed or conflicting files; refusing to overwrite")
    arch = platform.machine()
    if arch not in DIGESTS or not Path("/run/systemd/system").is_dir():
        raise ValueError("Requires systemd on Linux x86_64 or aarch64")
    binary = download(arch)
    SERVER.parent.mkdir()
    SERVER.parent.chmod(0o755)
    write(SERVER, binary, 0o755)
    write(ROOT / "block.acl", outbound_acl(address))
    write(UNIT, SERVICE, 0o644)
    write(BIN, Path(__file__).read_bytes(), 0o755)
    write(ROOT / "host", str(address) + "\n")
    run("systemctl", "daemon-reload")
    print("Installed. No listeners started. Next: pyvpn-shadowrocket add alice 8388")


def uri(host, name, config):
    auth = f"{config['method']}:{config['password']}".encode()
    userinfo = base64.urlsafe_b64encode(auth).decode().rstrip("=")
    return f"ss://{userinfo}@{host}:{config['server_port']}#{quote('pyvpn-' + name)}"


def port_number(text):
    port = int(text)
    if not 1024 <= port <= 65535 or port in (4500, 8443, 8444):
        raise ValueError("Choose an unused non-privileged port outside the VPN ports")
    return port


def username(name):
    if not re.fullmatch("[a-z][a-z0-9-]{0,30}", name):
        raise ValueError("Use a lowercase name such as alice or bob-2")
    return name


def unit(name):
    return f"pyvpn-shadowrocket@{name}.service"


def sockets(port):
    rows = run("ss", "-H", "-lntu", f"sport = :{port}").splitlines()
    return {row.split()[0] for row in rows if row.strip()}


def configs():
    return {p.stem: json.loads(p.read_text()) for p in ROOT.glob("*.json")}


def add(host, name, port):
    config = ROOT / f"{name}.json"
    link = ROOT / f"{name}.txt"
    if config.exists() or link.exists():
        raise ValueError("Account exists; the original credential was not changed")
    if any(c["server_port"] == port for c in configs().values()) or sockets(port):
        raise ValueError("TCP or UDP port already in use")
    data = dict(server="0.0.0.0", server_port=port, method="aes-256-gcm",
                password=secrets.token_urlsafe(32), mode="tcp_and_udp", timeout=600,
                security={"replay_attack": {"policy": "reject"}})
    write(config, json.dumps(data, indent=2) + "\n")
    try:
        run("systemctl", "enable", "--now", unit(name))
        for _ in range(25):
            if sockets(port) == {"tcp", "udp"}:
                run("systemctl", "is-active", "--quiet", unit(name))
                break
            time.sleep(0.2)
        else:
            raise RuntimeError(f"Listener not ready; check journalctl -u {unit(name)}")
        write(link, uri(host, name, data) + "\n")
    except Exception:
        run("systemctl", "disable", "--now", unit(name))
        config.unlink(missing_ok=True)
        raise
    print(f"Ready: {host}:{port} TCP+UDP. Private import link file: {link}")


def revoke(name):
    if name not in configs():
        raise ValueError("Unknown account")
    run("systemctl", "disable", "--now", unit(name))
    (ROOT / f"{name}.txt").unlink(missing_ok=True)
    (ROOT / f"{name}.json").unlink()
    print("Revoked:", name)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    commands.add_parser("install").add_argument("host")
    new = commands.add_parser("add")
    new.add_argument("name", type=username)
    new.add_argument("port", type=port_number)
    commands.add_parser("list")
    commands.add_parser("revoke").add_argument("name", type=username)
    args = parser.parse_args()
    if sys.platform != "linux" or os.geteuid() != 0:
        raise RuntimeError("Run as root on Linux")
    import fcntl

    os.umask(0o077)
    os.environ["PATH"] = "/usr/sbin:/usr/bin:/sbin:/bin"
    ROOT.mkdir(mode=0o700, exist_ok=True)
    if ROOT.is_symlink() or ROOT.stat().st_uid != 0 or ROOT.stat().st_mode & 0o077:
        raise RuntimeError("Configuration directory must be private and owned by root")
    with (ROOT / ".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if args.action == "install":
            install(args.host)
            return
        host = (ROOT / "host").read_text().strip()
        if args.action == "add":
            add(host, args.name, args.port)
        elif args.action == "list":
            for name, data in sorted(configs().items()):
                print(name, f"{host}:{data['server_port']}", ROOT / f"{name}.txt")
        elif args.action == "revoke":
            revoke(args.name)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError, tarfile.TarError) as exc:
        sys.exit(f"pyvpn-shadowrocket: {exc}")
