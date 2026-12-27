"""Isolate native keyring calls so an unavailable desktop cannot block a CLI."""

import sys


def main():
    try:
        from keyring.errors import KeyringLocked

        if sys.platform == "darwin":
            from keyring.backends.macOS import Keyring
        elif sys.platform == "win32":
            from keyring.backends.Windows import WinVaultKeyring as Keyring
        else:
            from keyring.backends.SecretService import Keyring
    except ImportError:
        return 10
    try:
        value = Keyring().get_password(*sys.argv[1].split("/", 1))
        if value is None:
            return 11
        sys.stdout.buffer.write(value.encode())
    except KeyringLocked:
        return 12
    except PermissionError:
        return 13
    except Exception:
        return 14
    return 0


if __name__ == "__main__":
    sys.exit(main())
