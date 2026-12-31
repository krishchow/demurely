"""Read one 1Password field with the signed-in op command."""

import re, subprocess
from . import generated as g


def read(target, timeout):
    ref = "op://" + target
    options = g.SPEC["op_cli"]
    try:
        proc = subprocess.run(
            ["op", "read", "--no-newline", "--cache=false"]
            + ["--format", "human-readable", ref],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=options["timeout"] if timeout is None else timeout,
        )
    except FileNotFoundError:
        raise g.DependencyMissing() from None
    if not proc.returncode:
        return proc.stdout
    message = proc.stderr.decode("utf-8", "replace").replace(ref, "").lower()
    for pattern, name in options["errors"]:
        if re.search(pattern, message):
            raise getattr(g, name)()
    raise g.ProviderUnavailable()
