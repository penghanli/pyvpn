"""Run with python -m unittest discover -s shadowrocket. No system changes."""

import base64
import contextlib
import io
import ipaddress
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from urllib.parse import urlsplit

import pyvpn_shadowrocket as app


class EndpointTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        paths = patch.object(app, "ROOT", self.root)
        paths.start()
        self.addCleanup(paths.stop)
        self.host = "192.0.2.3"

    def test_import_export_and_revocation(self):
        output = io.StringIO()
        with patch.object(app, "run", return_value="") as run, \
             patch.object(app, "sockets", side_effect=[set(), {"tcp", "udp"}, set(), {"tcp", "udp"}]), \
             contextlib.redirect_stdout(output):
            app.add(self.host, "one", 8388)
            app.add(self.host, "two", 8389)
            one = app.configs()["one"]
            other = app.configs()["two"]
            self.assertNotEqual(one["password"], other["password"])
            link = urlsplit((self.root / "one.txt").read_text().strip())
            self.assertEqual((link.scheme, link.hostname, link.port), ("ss", self.host, 8388))
            self.assertEqual(base64.urlsafe_b64decode(link.username + "===").decode(),
                             "aes-256-gcm:" + one["password"])
            self.assertNotIn(one["password"], output.getvalue())
            self.assertNotIn(link.username, output.getvalue())
            self.assertNotIn(one["password"], str(run.call_args_list))
            if os.name == "posix":
                for path in self.root.iterdir():
                    self.assertEqual(path.stat().st_mode & 0o077, 0)
            for name, port in [("one", 8391), ("three", 8389)]:
                with self.assertRaises(ValueError):
                    app.add(self.host, name, port)
            self.assertEqual(app.configs()["one"], one)
            app.revoke("one")
            run.assert_called_with("systemctl", "disable", "--now", app.unit("one"))
            self.assertFalse((self.root / "one.txt").exists())
            self.assertEqual(app.configs(), {"two": other})

    def test_collision_and_failed_start(self):
        with patch.object(app, "run") as run, patch.object(app, "sockets", return_value={"udp"}):
            with self.assertRaises(ValueError):
                app.add(self.host, "one", 8388)
            run.assert_not_called()
        with patch.object(app, "run", side_effect=[RuntimeError("failed"), ""]) as run, \
             patch.object(app, "sockets", return_value=set()):
            with self.assertRaises(RuntimeError):
                app.add(self.host, "one", 8388)
            run.assert_called_with("systemctl", "disable", "--now", app.unit("one"))
        self.assertEqual(list(self.root.iterdir()), [])

    def test_validation(self):
        for text in ("../root", "a.service", "bad name", "x\n", "-option"):
            with self.assertRaises(ValueError):
                app.username(text)
        for port in ("22", "500", "4500", "8443", "8444", "65536"):
            with self.assertRaises(ValueError):
                app.port_number(port)
        self.assertIn("169.254.0.0/16", app.BLOCK)
        self.assertIn("127.0.0.0/8", app.BLOCK)
        self.assertIn("10.0.0.0/8", app.BLOCK)
        self.assertIn("DynamicUser=yes", app.SERVICE)

    def test_acl_keeps_public_ipv4_reachable(self):
        rules = [ipaddress.ip_network(line) for line in app.outbound_acl("8.8.4.4").splitlines()[1:]]

        def denied(host):
            ip = ipaddress.IPv4Address(host)
            mapped = ipaddress.IPv6Address("::ffff:" + host)
            return any(ip in net or mapped in net for net in rules)

        self.assertFalse(denied("1.1.1.1"))
        for addr in ("127.0.0.1", "10.8.0.1", "10.89.42.1", "169.254.169.254", "8.8.4.4"):
            self.assertTrue(denied(addr))
        self.assertIn(" ::/0", app.SERVICE)
