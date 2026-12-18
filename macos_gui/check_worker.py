"""macOS CI: exercise the packaged root helper and local IPC without touching routes."""

import asyncio
import platform
import ssl
import subprocess
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from pyvpn import macos_session
from pyvpn.auth import certificate_fingerprint
from pyvpn.framing import read_frame, write_frame
from pyvpn.profiles import ServerProfile


async def check(work: Path, executable: Path) -> None:
    subprocess.run(["osacompile", "-o", work / "authorize.scpt", "-e", macos_session.AUTHORIZE], check=True)
    cert, key = work / "test.pem", work / "test.key"
    subprocess.run([
        "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
        "-subj", "/CN=localhost", "-keyout", key, "-out", cert,
    ], check=True)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    fingerprint = certificate_fingerprint(ssl.PEM_cert_to_DER_cert(cert.read_text()))
    hello = asyncio.get_running_loop().create_future()

    async def reject(reader, writer):
        hello.set_result(await read_frame(reader))
        await write_frame(writer, {"type": "error", "message": "authentication failed"})
        await reader.read()
        writer.close()
        await writer.wait_closed()

    def launch(path):
        return subprocess.Popen(
            ["sudo", "-n", "/usr/bin/arch", "-" + platform.machine(), executable, "--tunnel-worker", path],
            stdin=subprocess.DEVNULL,
        )

    server = await asyncio.start_server(reject, "127.0.0.1", 0, ssl=context)
    async with server:
        port = server.sockets[0].getsockname()[1]
        profile = ServerProfile("test", "127.0.0.1", port, "local-test-only", fingerprint)
        session = macos_session.MacSession(profile)
        with patch.object(macos_session, "_launch", launch):
            session.start()
            await asyncio.to_thread(session.join, 45)
            session.stop.set()
        assert not session.is_alive(), "worker did not exit"
        events = []
        while not session.events.empty():
            events.append(session.events.get_nowait())
        print(events)
        assert [state for state, _ in events] == ["connecting", "error", "done"]
        assert "认证失败" in events[1][1] and profile.token not in str(events)
        assert hello.done() and hello.result()["token"] == profile.token


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="pyvpn smoke ") as directory:
        work = Path(directory)
        subprocess.run(["ditto", "-x", "-k", sys.argv[1], work], check=True)
        executable, = work.glob("*/pyvpn.app/Contents/MacOS/pyvpn")
        subprocess.run(["codesign", "--verify", "--deep", "--strict", executable.parents[2]], check=True)
        subprocess.run(
            ["/usr/bin/arch", "-" + platform.machine(), executable, "--smoke-test"],
            timeout=60, env={"HOME": directory, "PATH": "/usr/bin:/bin"}, check=True,
        )
        asyncio.run(check(work, executable))
