import json, os, tempfile, threading, time, unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch
import demurely as d

CASES = json.loads(Path(__file__).with_name("vault.json").read_text())
NAMES = ("VAULT_ADDR", "VAULT_TOKEN", "VAULT_ROLE_ID", "VAULT_SECRET_ID")


class Stub(BaseHTTPRequestHandler):
    def answer(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        self.server.seen.append((self.headers.get("X-Vault-Token"), body))
        reply = self.server.replies.get(f"{self.command} {self.path}", [500, {}])
        if reply[0] == 0:
            time.sleep(1)
            return
        self.send_response(reply[0])
        if reply[0] == 307:
            self.send_header("Location", "/elsewhere")
        data = b"oops" if reply[1] is None else json.dumps(reply[1]).encode()
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_GET = do_POST = answer

    def log_message(self, *args):
        pass


class Vault(unittest.TestCase):
    def test_cases(self):
        server = ThreadingHTTPServer(("127.0.0.1", 0), Stub)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "secret-id").write_text("s3cret\n")
            for c in CASES:
                server.replies, server.seen = c["replies"], []
                env = {
                    **dict.fromkeys(NAMES, ""),
                    "VAULT_ADDR": f"http://127.0.0.1:{server.server_port}/",
                    "CREDENTIALS_DIRECTORY": tmp,
                    "http_proxy": "http://127.0.0.1:1",
                    **c["env"],
                }
                r = d.Resolver(allowed_schemes=["vault", "systemd"], timeout=c.get("timeout", 5))
                with self.subTest(c["name"]), patch.dict(os.environ, env):
                    ref = c.get("ref", "vault://secret/app#token")
                    if "error" in c:
                        with self.assertRaises(getattr(d, c["error"])) as result:
                            r.resolve(ref)
                        self.assertNotIn("SENSITIVE", str(result.exception))
                    else:
                        self.assertEqual(r.resolve(ref), c["value"])
                        self.assertEqual(server.seen[-1][0], c["sent"])
                    if "login" in c:
                        self.assertEqual(json.loads(server.seen[0][1]), c["login"])

    @unittest.skipUnless(os.getenv("TEST_VAULT"), "external integration")
    def test_server(self):
        ref = os.environ["TEST_VAULT"]
        self.assertEqual(d.Resolver(allowed_schemes=["vault"]).resolve(ref), "demo")
