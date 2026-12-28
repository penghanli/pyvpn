"""In-memory packet cost, including both peers but excluding sockets and TUN I/O.

Run from the repo root after installing the project in editable mode:
    python benchmarks/packets.py
"""

import asyncio
import ipaddress
import statistics
import time
from types import SimpleNamespace

from pyvpn.client import ClientSession, VpnClient
from pyvpn.constants import PACKET_TYPE_DATA
from pyvpn.crypto import TunnelCipher, new_session_keys
from pyvpn.server import ActiveSession, VpnServer


class Sink:
    count = 0

    def offer(self, packet):
        self.count += 1


async def measure(size: int, pairs: int = 30_000, rounds: int = 5) -> None:
    vip = ipaddress.IPv4Address("10.8.0.2")
    addr = ("127.0.0.1", 8444)
    keys = new_session_keys()
    config = SimpleNamespace(subnet="10.8.0.0/24", server_vip="10.8.0.1", client_vip=str(vip),
                             max_clients=10, session_timeout=60)
    server = VpnServer(config)
    client = VpnClient(config)
    session = ActiveSession(1, "bench", vip, keys, TunnelCipher(keys.c2s), TunnelCipher(keys.s2c),
                            client_addr=addr, last_udp_seen=time.monotonic())
    server._add_session(session)
    client.session = ClientSession(1, str(vip), config.server_vip, "1.1.1.1", *addr, keys,
                                   TunnelCipher(keys.c2s), TunnelCipher(keys.s2c))
    client.server_udp_addr = addr
    client.tun = object()
    client.tun_writer, server.tun_writer = Sink(), Sink()
    client.udp_transport = SimpleNamespace(sendto=server.handle_udp_datagram)
    server.udp_transport = SimpleNamespace(sendto=client.handle_udp_datagram)
    header = b"\x45\x00" + size.to_bytes(2, "big") + bytes(8)
    remote = ipaddress.IPv4Address("192.0.2.1").packed
    up = header + vip.packed + remote + bytes(size - 20)
    down = header + remote + vip.packed + bytes(size - 20)
    costs, cpu_costs = [], []
    for n in [1000] + [pairs] * rounds:
        cpu_start = time.process_time_ns()
        start = time.perf_counter_ns()
        for _ in range(n):
            client._send_udp(PACKET_TYPE_DATA, up)
            server._send_udp(session, PACKET_TYPE_DATA, down)
        costs.append((time.perf_counter_ns() - start) / (2 * n))
        cpu_costs.append((time.process_time_ns() - cpu_start) / (2 * n))
    assert client.tun_writer.count == server.tun_writer.count == pairs * rounds + 1000
    cost = statistics.median(costs[1:])
    cpu = statistics.median(cpu_costs[1:])
    print(f"{size:4} bytes: {cost:.0f} ns/packet, {cpu:.0f} CPU ns/packet, {1e9 / cost:.0f} packets/s")


if __name__ == "__main__":
    for length in (64, 1280):
        asyncio.run(measure(length))
