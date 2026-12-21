"""Kitman must never reach the network. Run:  python -m unittest discover tests"""
import ast
import asyncio
import socket
import sys
import unittest
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import _stub_tk  # noqa: E402,F401
import Kitman  # noqa: E402,F401  - importing it switches the network off for this process


GUARD = "disabled inside Kitman"     # the message Kitman's guard raises - proves it was Kitman that said no


class OfflineTest(unittest.TestCase):

    def test_tcp_connect_blocked(self):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        with self.assertRaisesRegex(OSError, GUARD):
            s.connect(("1.1.1.1", 443))
        s.close()

    def test_create_connection_blocked(self):
        with self.assertRaisesRegex(OSError, GUARD):
            socket.create_connection(("example.com", 80), timeout=2)

    def test_dns_blocked(self):
        for call in (lambda: socket.getaddrinfo("example.com", 443),
                     lambda: socket.gethostbyname("example.com"),
                     lambda: socket.gethostbyaddr("1.1.1.1"),
                     lambda: socket.getnameinfo(("1.1.1.1", 443), 0)):
            with self.assertRaisesRegex(OSError, GUARD):
                call()

    def test_udp_blocked(self):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        with self.assertRaisesRegex(OSError, GUARD):
            s.sendto(b"x", ("8.8.8.8", 53))
        s.close()

    def test_http_libraries_blocked(self):
        with self.assertRaisesRegex(OSError, GUARD):
            urllib.request.urlopen("http://example.com", timeout=2)

    def test_asyncio_blocked(self):
        async def go():
            await asyncio.open_connection("example.com", 80)
        with self.assertRaisesRegex(OSError, GUARD):
            asyncio.run(go())

    def test_lock_test_never_targets_a_real_host(self):
        # the "Test the lock" button aims at TEST-NET-1, which isn't routed on the internet
        self.assertEqual(Kitman.FW_TEST_ADDR[0], "192.0.2.1")

    def test_no_network_libraries_in_the_app(self):
        banned = {"urllib", "http", "requests", "ftplib", "smtplib", "ssl", "webbrowser", "httpx", "aiohttp"}
        for name in ("Kitman.py", "kitman_shortcut.py", "kitman_lang.py"):
            tree = ast.parse((ROOT / name).read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    mods = [a.name for a in node.names]
                elif isinstance(node, ast.ImportFrom):
                    mods = [node.module or ""]
                else:
                    continue
                for m in mods:
                    self.assertNotIn(m.split(".")[0], banned, f"{name} imports {m}")


if __name__ == "__main__":
    unittest.main()
