#!/usr/bin/env python3
"""Save a new secret where a Demurely reference points.

    add_secret.py op-cli://Private/openrouter-my-app-eval/credential
    add_secret.py vault://secret/openrouter-my-app-eval#credential
    pbpaste | add_secret.py <reference>
    add_secret.py --page vault://...    print the web page where a person can add it instead

Asks for the value without showing it, or reads it from a pipe. The value is never an argument, is
never printed and is not written to a file. An existing secret is never changed. Python 3.9+, no packages.

op-cli needs the 1Password CLI, signed in. --account picks one of several (or OP_ACCOUNT).
vault needs VAULT_ADDR, and VAULT_TOKEN or the token that `bao login` saved. KV v2 only. --page
needs the address alone.
"""

import argparse
import getpass
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import quote, urlsplit


class Problem(Exception):
    pass


def op(args, account, value=None):
    command = ["op", *args, *(["--account", account] if account else [])]
    try:
        done = subprocess.run(command, input=value, capture_output=True, text=True, timeout=120)
    except FileNotFoundError:
        raise Problem("The 1Password CLI (op) is not installed.") from None
    except subprocess.TimeoutExpired:
        raise Problem("1Password did not answer in time.") from None
    if done.returncode:
        raise Problem("1Password: " + (done.stderr.strip().splitlines() or ["failed"])[-1])
    return done.stdout


class OnePassword:
    page = None

    def __init__(self, target, account):
        parts = target.split("/")
        if len(parts) != 3 or not all(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 _.-]*", part) for part in parts):
            raise Problem("Use op-cli://vault/item/field, with letters, digits, spaces and _ . - in each part.")
        self.vault, self.item, self.field = parts
        self.account = account or os.environ.get("OP_ACCOUNT")
        if not self.account:
            accounts = [one["url"] for one in json.loads(op(["account", "list", "--format", "json"], None) or "[]")]
            if len(accounts) > 1:
                raise Problem("Several 1Password accounts are signed in. Add --account with one of: " + ", ".join(accounts))
        self.where = f'"{self.item}" in the vault {self.vault}' + (f" of {self.account}" if self.account else "")

    def check(self):
        items = json.loads(op(["item", "list", "--vault", self.vault, "--format", "json"], self.account) or "[]")
        # 1Password allows two items with one name, and a reference to them then finds neither.
        if any(item["title"].lower() == self.item.lower() for item in items):
            raise Problem(f"There already is an item {self.where}. Nothing was changed.")

    def save(self, value):
        template = {"title": self.item, "category": "API_CREDENTIAL",
                    "fields": [{"id": self.field, "label": self.field, "type": "CONCEALED", "value": value}]}
        # op prints the new item, value included. It is caught here and dropped.
        op(["item", "create", "-", "--vault", self.vault, "--format", "json"], self.account, json.dumps(template))

    def read(self):
        return op(["read", "--no-newline", f"op://{self.vault}/{self.item}/{self.field}"], self.account)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


class Vault:
    def __init__(self, target, account):
        match = re.fullmatch(r"([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*)#([A-Za-z0-9_.-]+)", target)
        if not match or ".." in target:
            raise Problem("Use vault://mount/path#field.")
        mount, path, self.field = match.groups()
        address = os.environ.get("VAULT_ADDR", "").rstrip("/")
        parts = urlsplit(address)
        if parts.scheme != "https" and not (parts.scheme == "http" and parts.hostname in ("127.0.0.1", "localhost", "::1")):
            raise Problem("Set VAULT_ADDR to the https address of the server. Plain http is for this machine only.")
        self.page = f"{address}/ui/vault/secrets/{mount}/create?initialKey={quote(path, safe='')}"
        self.url = f"{address}/v1/{mount}/data/{path}"
        self.where = f"{mount}/{path} on {parts.netloc}"

    def sign_in(self):
        saved = Path.home() / ".vault-token"
        self.token = os.environ.get("VAULT_TOKEN") or (saved.read_text().strip() if saved.is_file() else "")
        if not self.token or "://" in self.token:
            raise Problem("Sign in first with `bao login` or `vault login`, or set VAULT_TOKEN. --page prints the web page instead.")

    def call(self, body=None):
        request = urllib.request.Request(self.url, data=json.dumps(body).encode() if body else None, method="POST" if body else "GET",
                                         headers={"X-Vault-Request": "true", "X-Vault-Token": self.token, "Content-Type": "application/json"})
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect)
        try:
            with opener.open(request, timeout=30) as reply:
                return json.load(reply)
        except urllib.error.HTTPError as error:
            text = error.read().decode(errors="replace")
            if error.code == 404 and not body:
                # A deleted version answers 404 too, with its metadata.
                return json.loads(text) if '"metadata"' in text else None
            if "check-and-set" in text:
                raise Problem(f"There already is a secret at {self.where}. Nothing was changed.") from None
            raise Problem({403: f"This token may not do that at {self.where}.", 404: f"There is no KV v2 engine for {self.where}.",
                           503: "The server is sealed."}.get(error.code, f"The server answered {error.code}.")) from None
        except (urllib.error.URLError, TimeoutError, OSError):
            raise Problem(f"No answer from {urlsplit(self.url).netloc}.") from None

    def check(self):
        self.sign_in()
        # A token that may write but not read is fine: the save below refuses to overwrite by itself.
        try:
            found = self.call()
        except Problem:
            return
        if found:
            raise Problem(f"There already is, or was, a secret at {self.where}. Nothing was changed.")

    def save(self, value):
        # cas 0: the server takes this only if nothing is there.
        self.call({"options": {"cas": 0}, "data": {self.field: value}})

    def read(self):
        return ((self.call() or {}).get("data", {}).get("data") or {}).get(self.field)


STORES = {"op-cli": OnePassword, "vault": Vault}


def main():
    parser = argparse.ArgumentParser(description="Save a new secret where a Demurely reference points. Asks for the value.")
    parser.add_argument("reference", help="op-cli://vault/item/field or vault://mount/path#field")
    parser.add_argument("--account", help="1Password account address, when several are signed in")
    parser.add_argument("--page", action="store_true", help="print the web page to add it on, and save nothing (vault only)")
    args = parser.parse_args()
    scheme, _, target = args.reference.partition("://")
    if scheme not in STORES:
        raise Problem(f"This can save to {' and '.join(STORES)} references only.")
    store = STORES[scheme](target, args.account)
    if args.page:
        if not store.page:
            raise Problem("1Password has no such page. Run this without --page.")
        print(store.page)
        return
    store.check()
    if sys.stdin.isatty():
        print(f"New secret: {store.where}", file=sys.stderr)
        value = getpass.getpass("Value (not shown): ")
    else:
        value = sys.stdin.read()
    value = value.rstrip("\r\n")
    if not value.strip():
        raise Problem("No value was given. Nothing was saved.")
    # Copying the command to run it replaces the key on the clipboard.
    if "add_secret.py" in value or args.reference in value:
        raise Problem("That is this command, not the key. Paste the command first, then copy the key, then press Enter. Nothing was saved.")
    store.save(value)
    try:
        same = store.read() == value
    except Problem as problem:
        print(f"Saved {store.where}, but it could not be read back: {problem}", file=sys.stderr)
        return
    if not same:
        raise Problem(f"Saved {store.where}, but it reads back differently. Look at it there.")
    print(f"Saved and read back: {args.reference} ({len(value)} characters)", file=sys.stderr)


if __name__ == "__main__":
    try:
        main()
    except Problem as problem:
        sys.exit(str(problem))
    except KeyboardInterrupt:
        sys.exit("\nStopped. Nothing was saved.")
