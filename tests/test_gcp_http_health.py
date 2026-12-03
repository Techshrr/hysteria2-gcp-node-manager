"""Actual loopback HTTP transport checks, not a mocked HTTP client."""
from http.server import BaseHTTPRequestHandler, HTTPServer
import threading
import unittest

from gcp_node.release_update import http_health


class LoopbackHealthTests(unittest.TestCase):
    def probe(self, status, payload, headers=None):
        seen = []

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                seen.append(self.path)
                self.send_response(status)
                for key, value in (headers or {}).items():
                    self.send_header(key, value)
                self.send_header('Content-Length', str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, *args):
                pass

        with HTTPServer(('127.0.0.1', 0), Handler) as server:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                result = http_health(server.server_port)
            finally:
                server.shutdown()
                thread.join(timeout=3)
            self.assertEqual(seen, ['/api/health'])
            return result

    def test_loopback_success(self):
        self.assertTrue(self.probe(200, b'{"ok":true}'))

    def test_loopback_rejects_non_boolean_extra_fields_and_bad_json(self):
        for body in (b'{"ok":1}', b'{"ok":true,"extra":1}',
                     b'{"ok":false,"ok":true}', b'not JSON', b'x' * 1025):
            with self.subTest(body=body[:40]):
                self.assertFalse(self.probe(200, body))

    def test_redirect_and_unhealthy_response_are_not_success(self):
        self.assertFalse(self.probe(302, b'', {'Location': 'http://127.0.0.1:1/'}))
        self.assertFalse(self.probe(503, b'{"ok":true}'))
