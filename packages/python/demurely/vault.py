"""Read one field of a KV v2 secret from Vault or OpenBao."""

import json, os, re, time, urllib.error, urllib.request
from .generated import *
from .generated import SPEC


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)


def _setting(name, resolve):
    value = os.getenv(name, "")
    match = re.match(SPEC["scheme"], value)
    if match:
        if match[1] not in ("env", "file", "systemd"):
            raise AuthenticationRequired()
        value = resolve(value)
    value = value.rstrip("\r\n")
    if not re.fullmatch(r"[\x21-\x7e]*", value):
        raise AuthenticationRequired()
    return value


def _call(url, deadline, token=None, body=None):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise ResolutionTimeout()
    headers = {"X-Vault-Request": "true"}
    if token:
        headers["X-Vault-Token"] = token
    if body is not None:
        headers["Content-Type"] = "application/json"
        body = json.dumps(body).encode()
    try:
        with _opener.open(
            urllib.request.Request(url, body, headers), timeout=remaining
        ) as reply:
            return reply.status, json.load(reply)
    except urllib.error.HTTPError as error:
        error.close()
        return error.code, None
    except urllib.error.URLError as error:
        if isinstance(error.reason, TimeoutError):
            raise ResolutionTimeout() from None
        raise ProviderUnavailable() from None


def _check(status, refused):
    if status in (501, 503):
        raise StoreLocked()
    if status in refused:
        raise refused[status]()
    if status != 200:
        raise ProviderUnavailable()


def read(target, resolve, timeout):
    deadline = time.monotonic() + timeout
    address = os.getenv("VAULT_ADDR", "").removesuffix("/")
    if not re.fullmatch(r"https?://[A-Za-z0-9.:\[\]-]+", address):
        raise ProviderUnavailable()
    token = _setting("VAULT_TOKEN", resolve)
    if not token:
        role = _setting("VAULT_ROLE_ID", resolve)
        secret = _setting("VAULT_SECRET_ID", resolve)
        if not role or not secret:
            raise AuthenticationRequired()
        status, reply = _call(
            address + "/v1/auth/approle/login",
            deadline,
            body={"role_id": role, "secret_id": secret},
        )
        _check(status, {400: AuthenticationRequired, 403: AuthenticationRequired})
        token = (reply.get("auth") or {}).get("client_token")
        if not token:
            raise ProviderUnavailable()
    path, field = target.split("#")
    mount, path = path.split("/", 1)
    status, reply = _call(f"{address}/v1/{mount}/data/{path}", deadline, token)
    _check(status, {403: PermissionDenied, 404: SecretNotFound})
    value = (reply["data"]["data"] or {})[field]
    if not isinstance(value, str):
        raise InvalidEncoding()
    return value.encode()
