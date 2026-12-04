import http.client
import json
import threading
import unittest
from http.server import ThreadingHTTPServer

from packetlab import pcap
from packetlab.viewer import make_handler


class ViewerHTTPTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler())
        cls.port = cls.httpd.server_address[1]
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()
        cls.thread.join(2)

    def request(self, method, path, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            conn.request(method, path, headers=headers or {})
            res = conn.getresponse()
            return res, res.read()
        finally:
            conn.close()

    def test_shell_and_csp(self):
        res, body = self.request("GET", "/")
        self.assertEqual(res.status, 200)
        self.assertIn(b"PacketLab", body)
        csp = res.getheader("Content-Security-Policy")
        self.assertIn("frame-ancestors 'none'", csp)
        self.assertIn("script-src 'self'", csp)
        self.assertEqual(res.getheader("X-Frame-Options"), "DENY")

    def test_head_has_length_but_no_body(self):
        res, body = self.request("HEAD", "/")
        self.assertEqual(res.status, 200)
        self.assertEqual(body, b"")
        self.assertGreater(int(res.getheader("Content-Length")), 100)

    def test_static_asset(self):
        res, body = self.request("GET", "/static/app.css")
        self.assertEqual(res.status, 200)
        self.assertEqual(res.getheader("Content-Type"), "text/css")
        self.assertIn(b"--accent", body)

    def test_scenario_index(self):
        res, body = self.request("GET", "/api/scenarios")
        self.assertEqual(res.status, 200)
        data = json.loads(body)
        self.assertEqual(data["scenarios"][0]["id"], "arp")

    def test_scenario_payload(self):
        res, body = self.request("GET", "/api/scenario/arp")
        self.assertEqual(res.status, 200)
        data = json.loads(body)
        self.assertEqual(len(data["steps"]), 2)
        self.assertEqual(data["steps"][0]["length"], 60)
        self.assertEqual(data["steps"][0]["layers"][0]["name"], "Ethernet II")

    def test_pcap_download(self):
        res, body = self.request("GET", "/api/scenario/arp/pcap")
        self.assertEqual(res.status, 200)
        self.assertEqual(res.getheader("Content-Type"), "application/vnd.tcpdump.pcap")
        self.assertIn('filename="arp.pcap"', res.getheader("Content-Disposition"))
        self.assertEqual(len(pcap.read(body)), 2)

    def test_unknown_scenario_is_404_json(self):
        res, body = self.request("GET", "/api/scenario/nope")
        self.assertEqual(res.status, 404)
        self.assertIn("unknown scenario", json.loads(body)["error"])

    def test_foreign_host_is_rejected(self):
        res, _body = self.request("GET", "/api/health", headers={"Host": "evil.example"})
        self.assertEqual(res.status, 400)

    def test_traversal_is_blocked(self):
        res, _body = self.request("GET", "/static/../viewer.py")
        self.assertEqual(res.status, 403)

    def test_health(self):
        res, body = self.request("GET", "/api/health")
        self.assertEqual(res.status, 200)
        data = json.loads(body)
        self.assertTrue(data["ok"])
        self.assertEqual(data["version"], "0.1.0")
