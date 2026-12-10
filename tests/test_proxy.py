"""Offline checks: preserve TLS handshake bytes and reject local targets."""

import socket
import ssl
import threading
import unittest
from unittest.mock import patch

import uu_connection_proxy as proxy


class ProxyTests(unittest.TestCase):
    def tearDown(self):
        proxy.CACHE.clear()
        proxy.BAD_IPS.clear()

    def test_clienthello_record_split_preserves_handshake(self):
        context = ssl.create_default_context()
        incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        client = context.wrap_bio(
            incoming, outgoing, server_side=False,
            server_hostname="api.nrd.nie.163.com",
        )
        with self.assertRaises(ssl.SSLWantReadError):
            client.do_handshake()
        hello = outgoing.read()
        original_size = int.from_bytes(hello[3:5], "big")
        original = hello[:5 + original_size]
        source, adapter_in = socket.socketpair()
        adapter_out, target = socket.socketpair()
        try:
            target.settimeout(2)
            source.sendall(original)
            proxy.forward_initial(adapter_in, adapter_out, "api.nrd.nie.163.com")
            actual = proxy.recv_exact(target, len(original) + 5)
            self.assertEqual(actual[:3], original[:3])
            self.assertEqual(int.from_bytes(actual[3:5], "big"), 1)
            self.assertEqual(actual[6:9], original[:3])
            self.assertEqual(int.from_bytes(actual[9:11], "big"), original_size - 1)
            self.assertEqual(actual[5:6] + actual[11:], original[5:])
            self.assertIn(b"api.nrd.nie.163.com", actual[5:6] + actual[11:])
        finally:
            for connection in (source, adapter_in, adapter_out, target):
                connection.close()

    def test_socks5_rejects_loopback_without_upstream(self):
        server = proxy.Server(("127.0.0.1", 0), proxy.Handler)
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            with socket.socket() as client:
                client.settimeout(2)
                client.connect(server.server_address)
                with patch.object(proxy.socket, "create_connection") as upstream:
                    client.sendall(b"\x05\x01\x00")
                    self.assertEqual(proxy.recv_exact(client, 2), b"\x05\x00")
                    client.sendall(
                        b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1")
                        + (443).to_bytes(2, "big")
                    )
                    self.assertEqual(proxy.recv_exact(client, 10)[:2], b"\x05\x02")
                    upstream.assert_not_called()
        finally:
            server.shutdown()
            server.server_close()
            worker.join(timeout=2)

    def test_http_connect_rejects_unrelated_domain(self):
        server = proxy.Server(("127.0.0.1", 0), proxy.Handler)
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            with socket.socket() as client:
                client.settimeout(2)
                client.connect(server.server_address)
                with patch.object(proxy.socket, "create_connection") as upstream:
                    client.sendall(b"CONNECT example.com:443 HTTP/1.1\r\n\r\n")
                    self.assertTrue(client.recv(4096).startswith(b"HTTP/1.1 403"))
                    upstream.assert_not_called()
        finally:
            server.shutdown()
            server.server_close()
            worker.join(timeout=2)

    def test_dial_upstream_failover_multi_ip_and_promotes_cache(self):
        proxy.CACHE.clear()
        proxy.CACHE["api.nrd.nie.163.com"] = (["1.1.1.1", "8.8.8.8"], proxy.time.monotonic() + 120)
        dialed = []
        sentinel = object()

        def fake_connect(addr, timeout=3):
            dialed.append(addr)
            if addr == ("1.1.1.1", 443):
                raise TimeoutError("timed out")
            return sentinel

        with patch.object(proxy.socket, "create_connection", side_effect=fake_connect), \
             patch.object(proxy, "resolve_system") as fallback:
            conn, ip = proxy.dial_upstream("api.nrd.nie.163.com", 443)
            self.assertIs(conn, sentinel)
            self.assertEqual(ip, "8.8.8.8")
            self.assertEqual(dialed, [("1.1.1.1", 443), ("8.8.8.8", 443)])
            fallback.assert_not_called()

            # Second call should dial promoted IP directly.
            dialed.clear()
            conn2, ip2 = proxy.dial_upstream("api.nrd.nie.163.com", 443)
            self.assertIs(conn2, sentinel)
            self.assertEqual(ip2, "8.8.8.8")
            self.assertEqual(dialed, [("8.8.8.8", 443)])

    def test_dial_upstream_falls_back_to_system_dns_on_unreachable_ip(self):
        proxy.CACHE.clear()
        dialed = []
        sentinel = object()

        def fake_connect(addr, timeout=3):
            dialed.append(addr)
            if addr == ("123.58.184.232", 443):
                raise TimeoutError("timed out")
            return sentinel

        with patch.object(proxy, "resolve", side_effect=lambda h: list(proxy.CACHE[h][0]) if h in proxy.CACHE else ["123.58.184.232"]), \
             patch.object(proxy, "resolve_system", return_value=["127.0.0.1", "124.160.141.98"]) as fallback, \
             patch.object(proxy.socket, "create_connection", side_effect=fake_connect):
            conn, ip = proxy.dial_upstream("api.nrd.nie.163.com", 443)
            self.assertIs(conn, sentinel)
            self.assertEqual(ip, "124.160.141.98")
            self.assertEqual(dialed, [("123.58.184.232", 443), ("124.160.141.98", 443)])
            self.assertEqual(fallback.call_count, 1)

            # Subsequent call hits cached fallback IP directly.
            dialed.clear()
            conn2, ip2 = proxy.dial_upstream("api.nrd.nie.163.com", 443)
            self.assertIs(conn2, sentinel)
            self.assertEqual(ip2, "124.160.141.98")
            self.assertEqual(dialed, [("124.160.141.98", 443)])

    def test_dial_upstream_falls_back_when_tcp_dns_fails_and_filters_private_ips(self):
        proxy.CACHE.clear()
        with patch.object(proxy, "resolve", side_effect=OSError("TCP DNS resolution failed")), \
             patch.object(proxy, "resolve_system", return_value=["127.0.0.1", "10.0.0.1", "100.64.0.1"]), \
             patch.object(proxy.socket, "create_connection") as upstream:
            with self.assertRaises(OSError):
                proxy.dial_upstream("api.nrd.nie.163.com", 443)
            upstream.assert_not_called()

        sentinel = object()
        with patch.object(proxy, "resolve", side_effect=OSError("TCP DNS resolution failed")), \
             patch.object(proxy, "resolve_system", return_value=["10.0.0.1", "112.13.123.98"]), \
             patch.object(proxy.socket, "create_connection", return_value=sentinel) as upstream:
            conn, ip = proxy.dial_upstream("api.nrd.nie.163.com", 443)
            self.assertIs(conn, sentinel)
            self.assertEqual(ip, "112.13.123.98")
            self.assertEqual(upstream.call_count, 1)
            self.assertEqual(upstream.call_args[0][0], ("112.13.123.98", 443))

    def test_dial_upstream_skips_duplicate_fallback_ip(self):
        proxy.CACHE.clear()
        dialed = []

        def fake_connect(addr, timeout=3):
            dialed.append(addr)
            raise TimeoutError("timed out")

        with patch.object(proxy, "resolve", return_value=["123.58.184.232"]), \
             patch.object(proxy, "resolve_system", return_value=["123.58.184.232"]), \
             patch.object(proxy.socket, "create_connection", side_effect=fake_connect):
            with self.assertRaises(TimeoutError):
                proxy.dial_upstream("api.nrd.nie.163.com", 443)
            self.assertEqual(dialed, [("123.58.184.232", 443)])

    def test_dial_upstream_skips_cooling_down_dead_ip(self):
        proxy.CACHE.clear()
        proxy.BAD_IPS.clear()
        dialed = []
        sentinel = object()

        def fake_connect(addr, timeout=3):
            dialed.append(addr)
            if addr == ("123.58.184.232", 443):
                raise TimeoutError("timed out")
            return sentinel

        with patch.object(proxy, "resolve", return_value=["123.58.184.232"]), \
             patch.object(proxy, "resolve_system", return_value=["60.188.233.97"]), \
             patch.object(proxy.socket, "create_connection", side_effect=fake_connect):
            conn, ip = proxy.dial_upstream("api.nrd.nie.163.com", 443)
            self.assertIs(conn, sentinel)
            self.assertEqual(ip, "60.188.233.97")
            self.assertEqual(dialed, [("123.58.184.232", 443), ("60.188.233.97", 443)])

            # Even after DNS cache expires, dead IP is skipped during cooldown.
            proxy.CACHE.clear()
            dialed.clear()
            conn2, ip2 = proxy.dial_upstream("api.nrd.nie.163.com", 443)
            self.assertIs(conn2, sentinel)
            self.assertEqual(ip2, "60.188.233.97")
            self.assertEqual(dialed, [("60.188.233.97", 443)])


if __name__ == "__main__":
    unittest.main()
