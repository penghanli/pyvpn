"""Run with python3 -m unittest discover -s ios_ikev2. No system changes."""

import contextlib
import io
import json
import os
from pathlib import Path
import plistlib
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

import pyvpn_ios as app


class GatewayTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        paths = patch.multiple(app, ROOT=root, PROFILES=root / "profiles", STATE=root / "state",
                               CONF=root / "ios.conf", KEY=root / "gateway.key",
                               SERVER=root / "server.pem", CA=root / "ca.pem")
        paths.start()
        self.addCleanup(paths.stop)
        if os.name == "nt" and shutil.which("openssl") and "OPENSSL_CONF" not in os.environ:
            conf = Path(shutil.which("openssl")).parents[1] / "ssl" / "openssl.cnf"
            if conf.is_file():
                env = patch.dict(os.environ, OPENSSL_CONF=str(conf))
                env.start()
                self.addCleanup(env.stop)
        self.state = dict(node="node123", host="192.0.2.1", pool="10.89.42.0/24",
                          dev="eth0", users={}, pending=[])

    def test_names_and_routes(self):
        for name in ("../user", "alice\n", "a/b", "a b", "a}evil", "a" * 32):
            with self.assertRaises(ValueError):
                app.check_name(name)
        self.assertEqual(app.select_pool([{"dst": "10.8.0.0/24"}]), "10.89.42.0/24")
        self.assertEqual(app.select_pool([{"dst": "10.0.0.0/8"}]), "172.27.241.0/24")
        with self.assertRaises(RuntimeError):
            app.select_pool([{"dst": x} for x in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")])

    def test_rules_only_allow_authenticated_forwarding(self):
        rules = list(app.rules(self.state))
        for table, chain, spec in rules:
            if chain == "INPUT" and spec.endswith("ACCEPT"):
                self.assertIn("-p udp -m multiport --dports 500,4500", spec)
            else:
                self.assertIn(self.state["pool"], spec)
            if chain == "FORWARD" and spec.endswith("ACCEPT"):
                self.assertIn("--pol ipsec", spec)
        self.assertNotIn("10.8.0.", str(rules))
        self.assertNotIn("844", str(rules))

    def test_port_collision_stops_before_package_changes(self):
        with patch.object(app.platform, "freedesktop_os_release",
                          return_value={"ID": "debian", "VERSION_ID": "12"}), \
             patch.object(Path, "is_dir", return_value=True), \
             patch.object(app.shutil, "which", return_value="ok"), \
             patch.object(app, "run", return_value=Mock(stdout=b"port in use")), \
             patch.object(subprocess, "run") as apt:
            with self.assertRaisesRegex(RuntimeError, "already in use"):
                app.install("1.2.3.4")
            apt.assert_not_called()

    def test_revoke_failure_is_visible_and_retryable(self):
        self.state["users"]["alice"] = "alice@node.invalid"
        with patch.object(app, "run", side_effect=RuntimeError("reload failed")):
            with self.assertRaisesRegex(RuntimeError, "reload failed"):
                app.revoke(self.state, "alice")
        saved = json.loads(app.STATE.read_text())
        self.assertEqual(saved["pending"], ["alice"])
        self.assertNotIn("alice", app.CONF.read_text())
        with self.assertRaises(ValueError):
            app.add(saved, "alice")
        with patch.object(app, "run", return_value=Mock(stdout=b"")):
            app.revoke(saved, "alice")
        self.assertEqual(saved["pending"], [])

    @unittest.skipUnless(shutil.which("openssl"), "requires OpenSSL")
    def test_real_certificates_profiles_and_reissue(self):
        app.init_ca(self.state["node"])
        app.issue(app.server_id(self.state), app.KEY, app.SERVER, server=True)
        original = app.run

        def isolated(*args, **kwargs):
            if args[0] in ("swanctl", "systemctl"):
                return Mock(stdout=b"")
            self.assertEqual(args[0], "openssl")
            return original(*args, **kwargs)

        def issue(name):
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                app.add(self.state, name)
            password = output.getvalue().split()[-1]
            path = app.PROFILES / (name + ".mobileconfig")
            if os.name == "posix":
                self.assertEqual(path.stat().st_mode & 0o077, 0)
            data = path.read_bytes()
            self.assertNotIn(password.encode(), data)
            ca, key, vpn = plistlib.loads(data)["PayloadContent"]
            self.assertEqual(ca["PayloadType"], "com.apple.security.root")
            ike = vpn["IKEv2"]
            self.assertEqual(ike["PayloadCertificateUUID"], key["PayloadUUID"])
            self.assertEqual(ike["RemoteIdentifier"], app.server_id(self.state))
            self.assertEqual(ike["LocalIdentifier"], self.state["users"][name])
            cert = subprocess.run(
                ["openssl", "pkcs12", "-nokeys", "-clcerts", "-passin", "env:TEST_PASSWORD"],
                input=key["PayloadContent"], capture_output=True, check=True,
                env=dict(os.environ, TEST_PASSWORD=password),
            ).stdout
            original("openssl", "verify", "-CAfile", app.CA, data=cert)
            san = original("openssl", "x509", "-noout", "-ext", "subjectAltName", data=cert)
            self.assertIn(ike["LocalIdentifier"].encode(), san.stdout)
            return ike["LocalIdentifier"]

        with patch.object(app, "run", side_effect=isolated):
            old = issue("alice")
            bob = issue("bob")
            with self.assertRaises(ValueError):
                app.add(self.state, "alice")
            app.revoke(self.state, "alice")
            self.assertIn(bob, app.CONF.read_text())
            self.assertNotIn(old, app.CONF.read_text())
            self.assertNotEqual(old, issue("alice"))
            before = app.KEY.read_bytes()
            app.renew_server(self.state)
            self.assertEqual(before, app.KEY.read_bytes())
            original("openssl", "verify", "-CAfile", app.CA, app.SERVER)
