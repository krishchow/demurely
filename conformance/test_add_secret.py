"""The skill's add_secret.py, against a stand-in op and a stand-in KV v2 server."""

import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

SCRIPT = Path(__file__).parent.parent / "skills/demurely/scripts/add_secret.py"
VALUE = "sk-made-up-value"
OP = f"""#!{sys.executable}
import json, os, sys
state = os.environ["FAKE_OP"]
items = json.load(open(state)) if os.path.exists(state) else []
args = sys.argv[1:]
with open(state + ".args", "a") as log: log.write(" ".join(args) + "\\n")
if args[:2] == ["account", "list"]: print(json.dumps([{{"url": u}} for u in os.environ["FAKE_ACCOUNTS"].split()]))
elif args[:2] == ["item", "list"]: print(json.dumps(items))
elif args[:3] == ["item", "create", "-"]:
    item = json.load(sys.stdin); json.dump(items + [item], open(state, "w")); print(json.dumps(item))
elif args[0] == "read": print(items[-1]["fields"][0]["value"], end="")
"""


class Kv(BaseHTTPRequestHandler):
    stored = {}

    def reply(self, code, body):
        self.send_response(code)
        self.end_headers()
        self.wfile.write(json.dumps(body).encode())

    def do_GET(self):
        found = self.stored.get(self.path)
        self.reply(200 if found else 404, {"data": {"data": found}} if found else {"errors": []})

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if self.headers["X-Vault-Token"] != "t0ken":
            return self.reply(403, {"errors": ["permission denied"]})
        if self.path in self.stored and body["options"]["cas"] == 0:
            return self.reply(400, {"errors": ["check-and-set parameter did not match the current version"]})
        self.stored[self.path] = body["data"]
        self.reply(200, {"data": {}})

    def log_message(self, *args):
        pass


class AddSecret(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.home = Path(folder.name)
        fake = self.home / "op"
        fake.write_text(OP)
        fake.chmod(0o700)
        self.env = {"PATH": f"{self.home}:{os.environ['PATH']}", "HOME": str(self.home), "FAKE_OP": str(self.home / "items"), "FAKE_ACCOUNTS": "one.example"}

    def add(self, *args, value=VALUE + "\n", **env):
        done = subprocess.run([sys.executable, SCRIPT, *args], input=value, capture_output=True, text=True, env={**self.env, **env})
        self.assertNotIn(VALUE, done.stdout + done.stderr)
        return done

    def test_one_password(self):
        ref = "op-cli://Private/openrouter-app-eval/credential"
        done = self.add(ref)
        self.assertEqual(done.returncode, 0, done.stderr)
        item = json.loads((self.home / "items").read_text())[0]
        self.assertEqual((item["title"], item["category"], item["fields"][0]["value"]), ("openrouter-app-eval", "API_CREDENTIAL", VALUE))
        self.assertNotIn(VALUE, (self.home / "items.args").read_text())
        again = self.add(ref)
        self.assertEqual(again.returncode, 1)
        self.assertIn("already is an item", again.stderr)
        self.assertEqual(len(json.loads((self.home / "items").read_text())), 1)

    def test_several_accounts_need_a_choice(self):
        ref = "op-cli://Private/a/credential"
        self.assertIn("one.example, two.example", self.add(ref, FAKE_ACCOUNTS="one.example two.example").stderr)
        self.assertFalse((self.home / "items").exists())
        self.assertEqual(self.add(ref, "--account", "two.example", FAKE_ACCOUNTS="one.example two.example").returncode, 0)

    def test_vault(self):
        Kv.stored = {}
        server = HTTPServer(("127.0.0.1", 0), Kv)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        env = {"VAULT_ADDR": f"http://127.0.0.1:{server.server_port}", "VAULT_TOKEN": "t0ken"}
        ref = "vault://secret/team/app#credential"
        self.assertIn("may not", self.add(ref, **{**env, "VAULT_TOKEN": "other"}).stderr)
        done = self.add(ref, **env)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(Kv.stored, {"/v1/secret/data/team/app": {"credential": VALUE}})
        self.assertIn("already is", self.add(ref, value="other", **env).stderr)
        self.assertEqual(Kv.stored["/v1/secret/data/team/app"], {"credential": VALUE})
        self.assertIn("https", self.add(ref, **{**env, "VAULT_ADDR": "http://vault.example"}).stderr)

    def test_page_needs_no_token(self):
        done = self.add("--page", "vault://secret/team/app#credential", VAULT_ADDR="https://vault.example/")
        self.assertEqual(done.stdout, "https://vault.example/ui/vault/secrets/secret/create?initialKey=team%2Fapp\n")
        self.assertEqual(self.add("--page", "op-cli://Private/a/credential").returncode, 1)

    def test_bad_input(self):
        for ref in ["op-cli://Private/a", "op-cli://Private/--x/f", "vault://secret/../x#f", "vault://secret/a", "env://A", "plain"]:
            self.assertEqual(self.add(ref, VAULT_ADDR="http://127.0.0.1:1", VAULT_TOKEN="x").returncode, 1, ref)
        self.assertIn("No value", self.add("op-cli://Private/a/credential", value="\n").stderr)
        self.assertIn("not the key", self.add("op-cli://Private/a/credential", value="! pbpaste | python3 x/add_secret.py op-cli://Private/a/credential").stderr)
        self.assertFalse((self.home / "items").exists())


if __name__ == "__main__":
    unittest.main()
