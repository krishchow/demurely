import json, os, tempfile, unittest
from pathlib import Path
from unittest.mock import patch
import demurely as d


class Tests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.path = self.dir / "vars"
        (self.dir / "token").write_bytes(b"line\n")
        (self.dir / "bytes").write_bytes(b"\xff")
        env = patch.dict(
            os.environ, CREDENTIALS_DIRECTORY=tmp.name, DM_SAMPLE="snow 雪", DM_EMPTY=""
        )
        env.start()
        self.addCleanup(env.stop)
        os.environ.pop("DM_UNSET", None)

    def test_cases(self):
        for c in json.loads(Path(__file__).with_name("cases.json").read_text()):
            with self.subTest(case=c):
                self.path.write_text(c["input"])
                if "error" in c:
                    with self.assertRaises(getattr(d, c["error"])):
                        d.dotenv_values(self.path, override=True)
                else:
                    self.assertEqual(
                        d.dotenv_values(self.path, override=True), c["values"]
                    )

    def test_atomic(self):
        self.path.write_text("DM_NEW=ok\nDM_SAMPLE=env://DM_UNSET")
        self.assertEqual(d.dotenv(self.path, override=True).get("DM_NEW"), "ok")
        self.assertEqual(d.dotenv_values(self.path)["DM_SAMPLE"], "snow 雪")
        with self.assertRaises(d.SecretNotFound):
            d.load_dotenv(self.path, override=True)
        self.assertNotIn("DM_NEW", os.environ)
        self.path.write_text("A=unknown://example")
        with self.assertRaises(d.UnsupportedProvider):
            d.dotenv_values(self.path, strict=True, override=True)

    def test_binary_and_paths(self):
        self.assertEqual(d.resolve_bytes("systemd://bytes"), b"\xff")
        ref = "file://" + str(self.dir / "token")
        self.assertEqual(d.Resolver(file_roots=[self.dir]).resolve(ref), "line\n")
        with self.assertRaises(d.PermissionDenied):
            d.resolve(ref)
        (self.dir / "link").symlink_to(self.dir / "token")
        with self.assertRaises(d.PermissionDenied):
            d.resolve("systemd://link")

    def test_redaction(self):
        def fail(target):
            raise RuntimeError("SENSITIVE")

        with self.assertRaises(d.ProviderUnavailable) as result:
            d.Resolver(providers={"env": fail}).resolve("env://A")
        self.assertNotIn("SENSITIVE", str(result.exception))

    @unittest.skipUnless(os.getenv("TEST_VALS"), "external integration")
    def test_vals(self):
        self.assertEqual(
            d.Resolver(allowed_schemes=["ref+"], vals_backends=["echo"]).resolve(
                "ref+echo://demo"
            ),
            "demo",
        )


class ProviderFailures(unittest.TestCase):
    @patch("demurely.subprocess.run")
    def test_keyring_lock(self, run):
        run.return_value.returncode = 12
        with self.assertRaises(d.StoreLocked):
            d.Resolver(allowed_schemes={"keyring"}).resolve("keyring://service/user")

    @patch("demurely.subprocess.run")
    def test_deadline(self, run):
        import subprocess

        run.side_effect = subprocess.TimeoutExpired("fixture", 1)
        with self.assertRaises(d.ResolutionTimeout):
            d.Resolver(allowed_schemes={"ref+"}, vals_backends={"echo"}).resolve(
                "ref+echo://test"
            )

    @patch.dict(os.environ, OP_SERVICE_ACCOUNT_TOKEN="")
    @patch("demurely.subprocess.run")
    def test_op_no_login_fallback(self, run):
        with self.assertRaises(d.AuthenticationRequired):
            d.Resolver(allowed_schemes={"op"}, vals_backends={"op"}).resolve(
                "op://a/b/c"
            )
        run.assert_not_called()
