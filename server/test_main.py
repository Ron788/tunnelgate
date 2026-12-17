import http.client
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

class Integration(unittest.TestCase):
    def test_registration_and_luci(self):
        with tempfile.TemporaryDirectory() as tmp:
            os.environ.update(DATA_DIR=tmp, DOMAIN="panel.example.test",
                              SSH_HOST_KEY="ssh-ed25519 TEST")
            spec = importlib.util.spec_from_file_location("panel", Path(__file__).with_name("main.py"))
            panel = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(panel)
            server = ThreadingHTTPServer(("127.0.0.1", 0), panel.Handler)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            def request(path, method="GET", body=None, cookie="", host=panel.DOMAIN):
                conn = http.client.HTTPConnection(*server.server_address, timeout=5)
                headers = {"Host": host, "Origin": "https://" + host, "Cookie": cookie}
                conn.request(method, path, body, headers)
                response = conn.getresponse()
                result = response.status, dict(response.getheaders()), response.read().decode()
                conn.close()
                return result
            try:
                self.assertEqual(request("/")[0], 200)
                self.assertEqual(request("/login", "POST", "key=wrong")[0], 403)
                status, headers, _ = request("/login", "POST", "key=" + panel.ADMIN)
                self.assertEqual(status, 303)
                cookie = headers["Set-Cookie"].split(";")[0]
                status, _, body = request("/add", "POST", "name=Test", cookie)
                self.assertEqual(status, 200)
                token = re.search(r"sh install.sh .*?&#x27;([A-Za-z0-9_-]+)&#x27;", body).group(1)
                subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", tmp + "/key"], check=True)
                pub = Path(tmp + "/key.pub").read_text().strip()
                payload = json.dumps({"token": token, "public_key": pub})
                status, _, body = request("/api/enroll", "POST", payload)
                self.assertEqual(status, 200)
                router = json.loads(body)
                self.assertEqual(request("/api/enroll", "POST", payload)[0], 403)
                self.assertIn('permitlisten="127.0.0.1:', Path(tmp + "/authorized_keys").read_text())
                host = router["id"] + ".luci." + panel.DOMAIN
                self.assertEqual(request("/", host=host)[0], 403)
                status, headers, _ = request("/open/" + router["id"], cookie=cookie)
                self.assertEqual(status, 303)
                grant = headers["Location"].split(host)[1]
                status, headers, _ = request(grant, host=host)
                self.assertEqual(status, 303)
                luci_cookie = headers["Set-Cookie"].split(";")[0]
                self.assertEqual(request(grant, host=host)[0], 403)
                class FakeLuCI(BaseHTTPRequestHandler):
                    def do_GET(self):
                        self.send_response(200)
                        self.send_header("Set-Cookie", "sysauth=test; Path=/")
                        self.end_headers()
                        self.wfile.write(b"LuCI test")
                    def log_message(self, *args): pass
                upstream = ThreadingHTTPServer(("127.0.0.1", 0), FakeLuCI)
                with panel.db() as db:
                    db.execute("UPDATE routers SET luciport=? WHERE id=?", (upstream.server_port, router["id"]))
                threading.Thread(target=upstream.serve_forever, daemon=True).start()
                try:
                    status, headers, body = request("/", host=host, cookie=luci_cookie)
                    self.assertEqual((status, body), (200, "LuCI test"))
                    self.assertIn("sysauth=test", headers["Set-Cookie"])
                finally:
                    upstream.shutdown()
                    upstream.server_close()
                self.assertEqual(request("/delete", "POST", "id=" + router["id"], cookie)[0], 200)
                self.assertEqual(Path(tmp + "/authorized_keys").read_text().strip(), "")
                self.assertEqual(request("/", host=host, cookie=luci_cookie)[0], 404)
            finally:
                server.shutdown()
                server.server_close()
                thread.join()

if __name__ == "__main__":
    unittest.main()
