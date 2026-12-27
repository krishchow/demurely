# Embedding in a CLI

Pass the dotenv path from your command builder. These examples return an
ordinary mapping and leave flags, exit status and rendering to your CLI.
Use the direct resolve, resolve_bytes / resolveBytes / ResolveBytes APIs for
a single reference. Never dump a settings object in a debug log.

```python
import demurely

def command(args):
    settings = demurely.dotenv_values(args.env_file)
    return deploy(token=settings["API_TOKEN"])
```

```typescript
import { dotenvValues } from "demurely";

program.command("deploy").option("--env-file <path>", "config", ".env")
  .action(async ({envFile}) => {
    const {API_TOKEN} = await dotenvValues(envFile);
    await deploy({token: API_TOKEN});
  });
```

```go
// Cobra RunE handler
func run(cmd *cobra.Command, args []string) error {
    path, err := cmd.Flags().GetString("env-file")
    if err != nil { return err }
    env, err := (demurely.Resolver{}).Open(path)
    if err != nil { return err }
    token, err := env.Get(cmd.Context(), "API_TOKEN")
    if err != nil { return err }
    return deploy(token)
}
```

To migrate an app, replace the existing dotenv load before importing modules
that depend on environment variables. Use a mapping to avoid global state.
Use override only when the file must supersede shell values.
