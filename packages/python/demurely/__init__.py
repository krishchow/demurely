"""Read-only secret references for trusted configuration."""

import copy, os, re, subprocess, sys
from pathlib import Path
from typing import Protocol
from .generated import *
from .generated import SPEC


class Provider(Protocol):
    def __call__(self, target: str) -> bytes: ...


def _read(path, roots):
    if (
        not path.is_absolute()
        or ".." in path.parts
        or str(path).startswith(("//", "\\\\"))
    ):
        raise InvalidReference()
    actual = path.resolve(strict=True)
    if not any(actual.is_relative_to(Path(r).resolve()) for r in roots):
        raise PermissionDenied()
    if not actual.is_file():
        raise InvalidReference()
    return actual.read_bytes()


def _text(data):
    try:
        return data.decode("utf-8")
    except UnicodeError:
        raise InvalidEncoding() from None


class Resolver:
    def __init__(
        self,
        *,
        allowed_schemes=None,
        file_roots=(),
        vals_backends=(),
        timeout=None,
        providers=None,
        strict=False,
    ):
        self.allowed = set(
            SPEC["defaults"] if allowed_schemes is None else allowed_schemes
        )
        self.roots = tuple(file_roots)
        self.backends = set(vals_backends)
        self.timeout = SPEC["timeout"] if timeout is None else timeout
        self.op_timeout = timeout
        self.op_account = None
        self.providers = providers or {}
        self.strict = strict

    def resolve(self, ref: str) -> str:
        return _text(self.resolve_bytes(ref))

    def resolve_bytes(self, ref: str) -> bytes:
        match = re.match(SPEC["scheme"], ref)
        if not match or "\0" in ref:
            raise InvalidReference()
        scheme = match[1]
        key = "ref+" if scheme.startswith("ref+") else scheme
        target = ref[match.end() :]
        pattern = SPEC["patterns"].get(key)
        if not pattern and key not in self.providers:
            raise UnsupportedProvider()
        if not re.fullmatch(pattern or r"[^\r\n]+", target):
            raise InvalidReference()
        if key not in self.allowed:
            raise PermissionDenied()
        try:
            if key in self.providers:
                return self.providers[key](target)
            if key == "env":
                return os.environ[target].encode()
            if key == "systemd":
                directory = os.getenv("CREDENTIALS_DIRECTORY")
                if not directory:
                    raise ProviderUnavailable()
                path = Path(directory) / target
                if path.is_symlink():
                    raise PermissionDenied()
                return _read(path, [directory])
            if key == "file":
                return _read(
                    Path(target[1:] if sys.platform == "win32" else target), self.roots
                )
            if key == "vault":
                from . import vault

                return vault.read(target, self.resolve, self.timeout)
            if key == "op-cli":
                from . import op_cli

                return op_cli.read(target, self.op_timeout, self.op_account)
            if key == "keyring":
                cmd = [sys.executable, "-m", "demurely.keychain", target]
            else:
                backend = "op" if key == "op" else scheme[4:]
                if backend not in self.backends or "ref+" in target:
                    raise PermissionDenied()
                if backend == "op" and not os.getenv("OP_SERVICE_ACCOUNT_TOKEN"):
                    raise AuthenticationRequired()
                cmd = ["vals", "get", "-s", "ref+" + ref if key == "op" else ref]
            try:
                proc = subprocess.run(
                    cmd,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    timeout=self.timeout,
                )
            except FileNotFoundError:
                raise DependencyMissing() from None
            if proc.returncode:
                categories = {
                    10: DependencyMissing,
                    11: SecretNotFound,
                    12: StoreLocked,
                    13: PermissionDenied,
                }
                raise (
                    categories.get(proc.returncode, ProviderUnavailable)
                    if key == "keyring"
                    else ProviderUnavailable
                )()
            return proc.stdout
        except ResolutionError:
            raise
        except (KeyError, FileNotFoundError):
            raise SecretNotFound() from None
        except PermissionError:
            raise PermissionDenied() from None
        except (TimeoutError, subprocess.TimeoutExpired):
            raise ResolutionTimeout() from None
        except Exception:
            raise ProviderUnavailable() from None

    def dotenv(self, path=".env", *, override=False):
        return Dotenv(path, self, override)

    def dotenv_values(self, path=".env", *, override=False):
        return self.dotenv(path, override=override).values()

    def load_dotenv(self, path=".env", *, override=False):
        values = self.dotenv_values(path, override=override)
        os.environ.update(values)
        return values


def parse(text):
    result = {}
    lines = iter(text.replace("\r\n", "\n").split("\n"))
    for line in lines:
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        m = re.match(SPEC["assignment"], line)
        if not m or "\0" in line:
            raise InvalidReference()
        raw = line[m.end() :]
        if raw.startswith(("'", '"')):
            quote = raw[0]
            parts = []
            i = 1
            while True:
                if i == len(raw):
                    raw = next(lines, None)
                    if raw is None:
                        raise InvalidReference()
                    parts.append("\n")
                    i = 0
                    continue
                if raw[i] == quote:
                    break
                if raw[i] == "\\" and i + 1 < len(raw) and raw[i + 1] in (quote, "\\"):
                    i += 1
                parts.append(raw[i])
                i += 1
            if not re.fullmatch(r"[ \t]*(#.*)?", raw[i + 1 :]):
                raise InvalidReference()
            value = "".join(parts)
        else:
            value = re.split(r"(?:^|[ \t]+)#", raw, maxsplit=1)[0].strip()
        result[m[2]] = value
    return result


class Dotenv:
    def __init__(self, path, resolver, override):
        try:
            self.entries = parse(_text(Path(path).read_bytes()))
        except FileNotFoundError:
            raise SecretNotFound() from None
        except OSError:
            raise PermissionDenied() from None
        self.resolver = resolver
        self.override = override

    def get(self, key):
        if key not in self.entries:
            raise SecretNotFound()
        if not self.override and key in os.environ:
            return os.environ[key]
        value = self.entries[key]
        match = re.match(SPEC["scheme"], value)
        if match and (
            self.resolver.strict
            or match[1] in SPEC["patterns"]
            or match[1].startswith("ref+")
            or match[1] in self.resolver.providers
        ):
            resolver = self.resolver
            if self.override or "OP_ACCOUNT" not in os.environ:
                resolver = copy.copy(resolver)
                resolver.op_account = self.entries.get("OP_ACCOUNT")
            value = resolver.resolve(value)
        if "\0" in value:
            raise InvalidEncoding()
        return value

    def values(self):
        return {key: self.get(key) for key in self.entries}


resolve = Resolver().resolve
resolve_bytes = Resolver().resolve_bytes


def dotenv(path=".env", *, override=False, **options):
    return Resolver(**options).dotenv(path, override=override)


def dotenv_values(path=".env", *, override=False, **options):
    return dotenv(path, override=override, **options).values()


def load_dotenv(path=".env", *, override=False, **options):
    return Resolver(**options).load_dotenv(path, override=override)
