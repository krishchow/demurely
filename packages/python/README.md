# Demurely

Keep secret **references** alongside ordinary settings in `.env`. Load them
into an existing CLI, read just one key, or build a configuration map without
changing the process environment. Python, TypeScript and Go share [one contract](https://github.com/krishchow/demurely/tree/main/spec/v1).

```dotenv
PORT=8080
API_TOKEN=env://SERVICE_TOKEN
```

Set `SERVICE_TOKEN` in the parent process. On a systemd service, change just
the second line to `API_TOKEN=systemd://cloudflare`. Your app still reads
`API_TOKEN`. Demurely never writes the resolved value to disk.

Use the [verified GitHub release](https://github.com/krishchow/demurely/releases/tag/v0.3.0) for Python and Node until registry publication is confirmed.

### Python 3.10+

```sh
pip install https://github.com/krishchow/demurely/releases/download/v0.3.0/demurely-0.3.0-py3-none-any.whl
```

```python
import demurely

demurely.load_dotenv()
settings = demurely.dotenv_values(".env")  # no process mutation
token = demurely.dotenv(".env").get("API_TOKEN")  # lazy
```

### TypeScript · Node 22+ ESM

```sh
npm install https://github.com/krishchow/demurely/releases/download/v0.3.0/demurely-0.3.0.tgz
```

```ts
import * as demurely from "demurely";

await demurely.loadDotenv();
const settings = await demurely.dotenvValues(".env");
const token = await (await demurely.dotenv(".env")).get("API_TOKEN");
```

### Go 1.23+

```sh
go get github.com/krishchow/demurely@v0.3.0
```

```go
// Inside a command handler with a context.Context:
settings, err := demurely.DotenvValues(ctx, ".env")
if err != nil { return err }
return start(ctx, settings["API_TOKEN"])
```

### CLI

The Python package includes a command for scripts written in any language.

```sh
demurely check .env
demurely run -- ./my-app
demurely --root /run/secrets resolve file:///run/secrets/key | consumer
```

Only `resolve` emits secret bytes. Check reports the number of effective
settings to stderr. Resolution errors exit 1, usage errors 2, launch errors
126. A successful run hands control to the child. Treat the child environment
as sensitive.

### Providers

| Reference | How to enable |
| --- | --- |
| `env://SERVICE_TOKEN` | Default |
| `systemd://cloudflare` | Default, delivered via `CREDENTIALS_DIRECTORY` |
| `file:///run/secrets/api` | Set allowed file roots |
| `keyring://service/account` | Explicitly allow keyring and install its adapter |
| `vault://secret/app#token` | Allow vault, set `VAULT_ADDR` and a token or AppRole |
| `op://vault/item/field` | Allow op and the op vals backend, supply service account auth |
| `op-cli://vault/item/field` | Allow op-cli, sign in to the 1Password CLI. Can ask for Touch ID |
| `ref+awsssm://app/key` | Allow ref+ and the awsssm vals backend |

Use the [provider guide](https://github.com/krishchow/demurely/blob/main/examples/providers.md)
for provisioning, native keyrings, Vault, AWS, 1Password and containers.
See [CLI integration](https://github.com/krishchow/demurely/blob/main/examples/cli.md)
and the [agent skill](https://github.com/krishchow/demurely/blob/main/skills/demurely/SKILL.md).

Install the skill into Claude Code, Codex, Cursor and others from a checkout with
[agentdist](https://github.com/krishchow/agentdist):

```sh
npx -y agentdist@0.2.0 install --package . --user
```

Use trusted configuration only. Existing process variables win unless you
request override. A map contains only declared keys. Loading resolves every
required value before changing the environment. Use lazy reads for fresh
provider lookups and avoid logging maps or references. No cache or fallback.

### Development

Install Python, uv, Go, Node and npm. Run `npm ci --prefix packages/typescript`
then `make check`. Edit the versioned spec, run `make generate` and commit all
generated changes. Set `TEST_VALS=1` with vals 0.54.0 on PATH to exercise the
external bridge. MIT licensed.
