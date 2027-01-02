import json, os, subprocess, sys, tempfile, unittest
from pathlib import Path
from unittest.mock import patch
import demurely as d

HERE = Path(__file__).resolve().parent
ARGS = ["read", "--no-newline", "--cache=false", "--format", "human-readable"]


class OpCli(unittest.TestCase):
    def test_cases(self):
        for case in json.loads((HERE / "op_cli.json").read_text()):
            with self.subTest(case["name"]), tempfile.TemporaryDirectory() as tmp:
                args = Path(tmp) / "args"
                env = {
                    "PATH": tmp if case.get("missing") else str(HERE),
                    "FAKE_OP_ARGS": str(args),
                    "FAKE_OP_STDOUT": case.get("stdout", ""),
                    "FAKE_OP_STDERR": case.get("stderr", ""),
                    "FAKE_OP_SLEEP": case.get("sleep", ""),
                }
                resolver = d.Resolver(
                    allowed_schemes=["op-cli"], timeout=case.get("timeout")
                )
                ref = case.get("ref", "op-cli://vault/item/field")
                with patch.dict(os.environ, env):
                    if "error" in case:
                        with self.assertRaises(getattr(d, case["error"])) as raised:
                            resolver.resolve(ref)
                        self.assertNotIn("SENSITIVE", str(raised.exception))
                    else:
                        self.assertEqual(resolver.resolve(ref), case["value"])
                if not case.get("missing"):
                    read = case.get("read", "op://vault/item/field")
                    self.assertEqual(args.read_text().splitlines(), [*ARGS, read])

    def test_account(self):
        for case in json.loads((HERE / "op_account.json").read_text()):
            with self.subTest(case["name"]), tempfile.TemporaryDirectory() as tmp:
                file = Path(tmp) / ".env"
                file.write_text(case["file"])
                env = {
                    "PATH": str(HERE),
                    "FAKE_OP_ARGS": str(Path(tmp) / "args"),
                    "FAKE_OP_STDOUT": "account",
                }
                if "process" in case:
                    env["OP_ACCOUNT"] = case["process"]
                with patch.dict(os.environ, env, clear=True):
                    resolver = d.Resolver(allowed_schemes=["op-cli"])
                    values = resolver.dotenv(file, override=case.get("override", False))
                    self.assertEqual(values.get("A"), case["account"])
                    # The account of one file does not stay with the resolver.
                    self.assertEqual(
                        resolver.resolve("op-cli://a/b/c"), case.get("process", "")
                    )

    def test_command_says_how_to_choose_an_account(self):
        with tempfile.TemporaryDirectory() as tmp:
            file = Path(tmp) / ".env"
            file.write_text("A=op-cli://vault/item/field")
            env = {
                "PATH": str(HERE),
                "PYTHONPATH": str(Path(d.__file__).parents[1]),
                "FAKE_OP_ARGS": str(Path(tmp) / "args"),
                "FAKE_OP_STDERR": "multiple accounts found. SENSITIVE",
            }
            code = "from demurely.cli import main; raise SystemExit(main())"
            result = subprocess.run(
                [sys.executable, "-c", code, "--file", file, "--op-cli", "check"],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(result.returncode, 1)
            self.assertTrue(result.stderr.startswith("AccountRequired\n"))
            self.assertIn("OP_ACCOUNT=<address>", result.stderr)
            self.assertNotIn("SENSITIVE", result.stderr)

    @patch("demurely.subprocess.run")
    def test_waits_for_a_person_unless_told_otherwise(self, run):
        run.return_value.returncode = 0
        run.return_value.stdout = b""
        for given, waits in ((None, 60), (5, 5)):
            d.Resolver(allowed_schemes=["op-cli"], timeout=given).resolve(
                "op-cli://a/b/c"
            )
            self.assertEqual(run.call_args.kwargs["timeout"], waits)

    @patch("demurely.subprocess.run")
    def test_op_and_op_cli_are_separate(self, run):
        for ref, scheme in (("op://a/b/c", "op-cli"), ("op-cli://a/b/c", "op")):
            with self.assertRaises(d.PermissionDenied):
                d.Resolver(allowed_schemes=[scheme], vals_backends=["op"]).resolve(ref)
        run.assert_not_called()
