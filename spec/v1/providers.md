| Reference | Source |
|---|---|
| `env://TOKEN` | Process variable |
| `file:///run/secrets/token` | Absolute path within configured roots |
| `systemd://token` | Delivered service credential |
| `keyring://service/account` | Native store, opt in |
| `op://vault/item/field` | 1Password via vals and a service account |
| `op-cli://vault/item/field` | 1Password via its signed-in CLI, opt in |
| `vault://secret/app#token` | Vault or OpenBao KV v2 field, opt in |
| `ref+awsssm://app/key` | Allowlisted vals backend |
