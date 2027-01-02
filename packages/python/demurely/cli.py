import argparse, os, sys
from . import AccountRequired, Resolver, ResolutionError

ACCOUNT_HINT = """Several 1Password accounts are signed in, and OP_ACCOUNT does not say which to use.
Add OP_ACCOUNT=<address> to the env file or put it before the command.
`op account list` shows the addresses."""


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--file", default=".env")
    p.add_argument("--root", action="append", default=[])
    p.add_argument("--keyring", action="store_true")
    p.add_argument("--vault", action="store_true")
    p.add_argument("--op-cli", action="store_true")
    p.add_argument("--vals", action="append", default=[])
    commands = p.add_subparsers(dest="action", required=True)
    commands.add_parser("resolve").add_argument("ref")
    commands.add_parser("check").add_argument("path", nargs="?")
    commands.add_parser("run").add_argument("command", nargs=argparse.REMAINDER)
    args = p.parse_args()
    allowed = {"file", "systemd", "env"}
    if args.keyring:
        allowed.add("keyring")
    if args.vault:
        allowed.add("vault")
    if args.op_cli:
        allowed.add("op-cli")
    if args.vals:
        allowed.update(["op", "ref+"])
    r = Resolver(file_roots=args.root, allowed_schemes=allowed, vals_backends=args.vals)
    try:
        if args.action == "resolve":
            sys.stdout.buffer.write(r.resolve_bytes(args.ref))
        elif args.action == "check":
            print(
                "Resolved",
                len(r.dotenv_values(args.path or args.file)),
                "variables",
                file=sys.stderr,
            )
        else:
            cmd = args.command
            if cmd[:1] == ["--"]:
                cmd = cmd[1:]
            if not cmd:
                p.error("missing command")
            os.execvpe(cmd[0], cmd, {**os.environ, **r.dotenv_values(args.file)})
    except ResolutionError as error:
        print(error.code, file=sys.stderr)
        if isinstance(error, AccountRequired):
            print(ACCOUNT_HINT, file=sys.stderr)
        return 1
    except OSError:
        print("Cannot execute command", file=sys.stderr)
        return 126
