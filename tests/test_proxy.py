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
        proxy.FAILED_IP_HOST.clear()
        proxy.IP_HOSTS.clear()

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

    def test_dial_upstream_literal_ip_falls_back_to_learned_host(self):
        proxy.CACHE.clear()
        proxy.learn_ip_hosts("api.nrd.nie.163.com", ["123.58.184.232", "112.13.123.98"])
        proxy.CACHE["api.nrd.nie.163.com"] = (
            ["123.58.184.232", "112.13.123.98"],
            proxy.time.monotonic() + 120,
        )
        dialed = []
        sentinel = object()

        def fake_connect(addr, timeout=3):
            dialed.append(addr)
            if addr == ("123.58.184.232", 443):
                raise TimeoutError("timed out")
            return sentinel

        with patch.object(proxy.socket, "create_connection", side_effect=fake_connect), \
             patch.object(proxy, "resolve", side_effect=lambda h: list(proxy.CACHE[h][0])):
            conn, ip = proxy.dial_upstream("123.58.184.232", 443)
            self.assertIs(conn, sentinel)
            self.assertEqual(ip, "112.13.123.98")
            self.assertEqual(dialed, [("123.58.184.232", 443), ("112.13.123.98", 443)])
            self.assertIn("123.58.184.232", proxy.BAD_IPS)
            self.assertEqual(proxy.FAILED_IP_HOST["123.58.184.232"][0], "api.nrd.nie.163.com")

    def test_literal_ip_without_learned_host_keeps_original_error(self):
        proxy.CACHE.clear()
        with patch.object(proxy.socket, "create_connection", side_effect=TimeoutError("timed out")) as dial:
            with self.assertRaises(OSError):
                proxy.dial_upstream("123.58.184.232", 443)
            self.assertEqual(dial.call_count, 1)
        self.assertNotIn("123.58.184.232", proxy.FAILED_IP_HOST)

    def test_literal_ip_non_443_is_not_redirected(self):
        proxy.CACHE.clear()
        proxy.learn_ip_hosts("api.nrd.nie.163.com", ["123.58.184.232"])
        with patch.object(proxy.socket, "create_connection", side_effect=TimeoutError("timed out")) as dial:
            with self.assertRaises(OSError):
                proxy.dial_upstream("123.58.184.232", 3544)
            self.assertEqual(dial.call_args[0][0], ("123.58.184.232", 3544))
            self.assertEqual(dial.call_count, 1)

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

            # Literal dead IPv4:443 learned from api.nrd.nie.163.com redirects via healthy domain IP.
            dialed.clear()
            conn3, ip3 = proxy.dial_upstream("123.58.184.232", 443, enable_p2p=True)
            self.assertIs(conn3, sentinel)
            self.assertEqual(ip3, "60.188.233.97")
            self.assertEqual(dialed, [("60.188.233.97", 443)])

    def test_socks5_udp_and_p2p_rejected_by_default(self):
        server = proxy.Server(("127.0.0.1", 0), proxy.Handler)
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            for req in (
                b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00",
                b"\x05\x01\x00\x01" + socket.inet_aton("10.28.186.166") + (52146).to_bytes(2, "big"),
            ):
                with socket.socket() as client:
                    client.settimeout(2)
                    client.connect(server.server_address)
                    with patch.object(proxy.socket, "create_connection") as upstream:
                        client.sendall(b"\x05\x01\x00")
                        self.assertEqual(proxy.recv_exact(client, 2), b"\x05\x00")
                        client.sendall(req)
                        self.assertEqual(proxy.recv_exact(client, 10)[:2], b"\x05\x02")
                        upstream.assert_not_called()
        finally:
            server.shutdown()
            server.server_close()
            worker.join(timeout=2)

    def test_socks5_udp_associate_relay_when_p2p_enabled(self):
        echo = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        echo.bind(("127.0.0.1", 0))
        echo.settimeout(2)
        echo_addr = echo.getsockname()
        echoed = []

        def echo_loop():
            while True:
                try:
                    data, src = echo.recvfrom(2048)
                except OSError:
                    return
                echoed.append(data)
                echo.sendto(b"ECHO:" + data, src)

        echo_thread = threading.Thread(target=echo_loop, daemon=True)
        echo_thread.start()

        server = proxy.Server(("127.0.0.1", 0), proxy.Handler)
        server.enable_p2p = True
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            with patch.object(proxy, "UDP_SEND_TARGET", lambda _: echo_addr):
                with socket.socket() as tcp_ctrl, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp_client:
                    tcp_ctrl.settimeout(2)
                    udp_client.settimeout(2)
                    tcp_ctrl.connect(server.server_address)
                    tcp_ctrl.sendall(b"\x05\x01\x00")
                    self.assertEqual(proxy.recv_exact(tcp_ctrl, 2), b"\x05\x00")
                    tcp_ctrl.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
                    resp = proxy.recv_exact(tcp_ctrl, 10)
                    self.assertEqual(resp[:2], b"\x05\x00")
                    relay_port = int.from_bytes(resp[8:10], "big")

                    # Loopback target must be dropped even with P2P enabled.
                    udp_client.sendto(
                        proxy.build_socks5_udp_packet("127.0.0.1", 52146, b"BAD_LOOPBACK"),
                        ("127.0.0.1", relay_port),
                    )
                    # Valid LAN P2P target must be relayed and echoed back.
                    udp_client.sendto(
                        proxy.build_socks5_udp_packet("10.28.186.166", 52146, b"HELLO_UDP"),
                        ("127.0.0.1", relay_port),
                    )
                    reply, _ = udp_client.recvfrom(2048)
                    parsed = proxy.parse_socks5_udp_packet(reply)
                    self.assertIsNotNone(parsed)
                    self.assertEqual(parsed[2], b"ECHO:HELLO_UDP")
                    self.assertEqual(echoed, [b"HELLO_UDP"])
        finally:
            echo.close()
            server.shutdown()
            server.server_close()
            worker.join(timeout=2)

    def test_is_p2p_allowed_ip_matches_go_security_boundary(self):
        import ipaddress
        for ip in ("1.1.1.1", "10.28.186.166", "172.16.0.5", "192.168.1.10", "100.64.0.1"):
            self.assertTrue(proxy.is_p2p_allowed_ip(ipaddress.ip_address(ip)), ip)
        for ip in ("0.0.0.0", "0.0.0.1", "127.0.0.1", "169.254.1.1", "192.0.2.1", "198.18.0.1", "224.0.0.1", "255.255.255.255", "::1"):
            self.assertFalse(proxy.is_p2p_allowed_ip(ipaddress.ip_address(ip)), ip)

    def test_socks5_p2p_tcp_connect_direct_relay_and_loopback_rejection(self):
        peer = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        peer.bind(("127.0.0.1", 0))
        peer.listen(2)
        peer_addr = peer.getsockname()
        received = []
        raw_payload = b"\x16\x03\x01\x00\x04P2P!"

        def peer_loop():
            try:
                conn, _ = peer.accept()
                with conn:
                    conn.settimeout(2)
                    data = proxy.recv_exact(conn, len(raw_payload))
                    received.append(data)
                    conn.sendall(b"P2P_OK")
            except OSError:
                pass

        peer_thread = threading.Thread(target=peer_loop, daemon=True)
        peer_thread.start()

        server = proxy.Server(("127.0.0.1", 0), proxy.Handler)
        server.enable_p2p = True
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            # Loopback must still be rejected in P2P mode.
            with socket.socket() as c_bad:
                c_bad.settimeout(2)
                c_bad.connect(server.server_address)
                c_bad.sendall(b"\x05\x01\x00")
                self.assertEqual(proxy.recv_exact(c_bad, 2), b"\x05\x00")
                c_bad.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + (52146).to_bytes(2, "big"))
                self.assertEqual(proxy.recv_exact(c_bad, 10)[:2], b"\x05\x02")

            # Valid LAN P2P target 10.28.186.166:52146 must connect and relay without TLS split.
            real_create = socket.create_connection
            with patch.object(proxy.socket, "create_connection", side_effect=lambda addr, timeout=3: real_create(peer_addr, timeout=2)):
                with socket.socket() as c_ok:
                    c_ok.settimeout(2)
                    c_ok.connect(server.server_address)
                    c_ok.sendall(b"\x05\x01\x00")
                    self.assertEqual(proxy.recv_exact(c_ok, 2), b"\x05\x00")
                    c_ok.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("10.28.186.166") + (52146).to_bytes(2, "big"))
                    self.assertEqual(proxy.recv_exact(c_ok, 10)[:2], b"\x05\x00")
                    c_ok.sendall(raw_payload)
                    self.assertEqual(proxy.recv_exact(c_ok, 6), b"P2P_OK")
                    self.assertEqual(received, [raw_payload])
        finally:
            peer.close()
            server.shutdown()
            server.server_close()
            worker.join(timeout=2)


if __name__ == "__main__":
    unittest.main()
