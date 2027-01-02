# Provisioning and authentication

Keep secret provisioning in the store's own tooling. These examples use
trusted files. Resolve only references your deployment is authorized to read.

## systemd

Provision an encrypted host credential as an administrator. Use a hidden input
prompt and a pipe. In a root shell with pipefail enabled:

```sh
install -d -m 700 /etc/credstore.encrypted
systemd-ask-password 'API token' | systemd-creds encrypt --name=cloudflare - /etc/credstore.encrypted/cloudflare
```

```ini
[Service]
Type=oneshot
LoadCredentialEncrypted=cloudflare:/etc/credstore.encrypted/cloudflare
WorkingDirectory=/opt/example
ExecStart=/opt/example/bin/demurely run -- /opt/example/bin/job
```

```ini
[Timer]
OnBootSec=60s
OnUnitActiveSec=5min
[Install]
WantedBy=timers.target
```

Put the timer and service in separate, equally named units. Use
`API_TOKEN=systemd://cloudflare`. Each service activation receives a fresh
credential. Long-running services require a restart for rotation. Text reads
preserve newlines, including those emitted by provisioning tools.

## Docker and Kubernetes

Mount a read-only secret at /run/secrets/token. Set
`API_TOKEN=file:///run/secrets/token` and explicitly allow /run/secrets.
Use file_roots in Python, fileRoots in TS, FileRoots in Go or the CLI --root.
Keep Kubernetes symlink targets inside the root. Avoid subPath for rotation.
On Windows use file:///C:/path/to/file with a matching local root.

## Desktop

After installing Demurely, run `pip install 'keyring>=25,<27'`, `npm install @napi-rs/keyring@^2.1.3`
or compile Go with `-tags keyring`. Use the native store UI or the Python
`keyring set myapp token` hidden prompt in the same account and backend.
Use `keyring://myapp/token`. Choose macOS Keychain, Windows Credential Locker
or an unlocked Linux Secret Service session. Test access from the actual
runtime. OS access controls and item identity can vary by adapter. There
is no unattended guarantee. Do not use a plaintext fallback.

## Vault and OpenBao

`vault://secret/app#token` reads the `token` field of `app` in the KV v2 engine
mounted at `secret`. It needs no extra program. Allow the `vault` scheme, or
pass `--vault` to the CLI. Give each machine its own AppRole with a policy for
just the paths it reads. In a root shell:

```sh
bao policy write example - <<'POLICY'
path "secret/data/app" { capabilities = ["read"] }
POLICY
bao auth enable approle
bao write auth/approle/role/example token_policies=example token_ttl=1m token_max_ttl=1m
bao read -field=role_id auth/approle/role/example/role-id
bao write -f -field=secret_id auth/approle/role/example/secret-id |
  systemd-creds encrypt --name=vault - /etc/credstore.encrypted/example-vault
```

```ini
[Service]
Environment=VAULT_ADDR=https://vault.example.com
Environment=VAULT_ROLE_ID=the-role-id
Environment=VAULT_SECRET_ID=systemd://vault
LoadCredentialEncrypted=vault:/etc/credstore.encrypted/example-vault
```

`VAULT_TOKEN` is used instead when set. These settings come from the process
environment, not from the dotenv file being loaded. Only the mount's first path
segment is supported, and KV v1 is not. Use https unless the network itself is
encrypted. For a private CA set SSL_CERT_FILE for Python and Go, or
NODE_EXTRA_CA_CERTS for Node.

## 1Password CLI

`op-cli://Vault/Item/field` runs `op read` with your own sign-in. Use it on a
machine with a person at it: with the desktop app integration on, 1Password can
ask for Touch ID or a password. It needs no service account and no vals.

```sh
# in .env
OP_ACCOUNT=team.1password.com
API_TOKEN=op-cli://Team/api/token

# in the terminal
demurely --op-cli run -- ./my-app
```

Set OP_ACCOUNT when several accounts are signed in, as a plain value. It applies
to the references in the same file, and one set in the process wins. Without it
the lookup fails with `AccountRequired`, before 1Password asks anything.

In code allow the `op-cli` scheme. The wait is 60 seconds unless you set a timeout. For unattended jobs use
`op://` with a service account, below, or give `op` a service account token.
`demurely run` reads each
value once, when the command starts. The command then keeps it until it is
restarted, so a long-running service asks once per start. Demurely itself stores
nothing, so run it again after changing a secret.

## vals

Install vals 0.54.0 separately and verify its checksum. Grant only the
schemes and backends you use. These are example policies for all providers.

```python
from demurely import Resolver
r = Resolver(allowed_schemes={"env","systemd","file","keyring","op","ref+"},
             file_roots=["/run/secrets"], vals_backends={"op","awsssm","vault","awssecrets"})
settings = r.dotenv_values()
```

```ts
import {Resolver} from "demurely";
const r = new Resolver({allowedSchemes:["env","systemd","file","keyring","op","ref+"],
  fileRoots:["/run/secrets"], valsBackends:["op","awsssm","vault","awssecrets"]});
const settings = await r.dotenvValues();
```

Go uses Resolver.AllowedSchemes and Resolver.ValsBackends slices.
For the CLI pass --keyring or repeat --vals BACKEND before the subcommand.

* 1Password: provision a read-only service account for one vault, supply
  OP_SERVICE_ACCOUNT_TOKEN at runtime and reference op://Vault/Item/field.
  Demurely requires this token to prevent the vals CLI login fallback.
* AWS: provision SecureString or Secrets Manager values using the console.
  Use an IAM role or a previously authenticated profile. Examples include
  ref+awsssm://app/token and ref+awssecrets://app/config#/token.
* Vault through vals, for engines other than KV v2: authenticate the process
  with a scoped identity. Use ref+vault://secret/data/app#/token. The fragment
  follows vals syntax.

Check the effective identity, credential delivery, backend policy and store
unlock state when lookups fail. Vals receives the locator as an argument and
inherits the process environment. Never put sensitive data in the locator.
Allow only noninteractive backend configurations for scheduled jobs.
