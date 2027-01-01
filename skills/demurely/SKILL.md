---
name: demurely
description: Keep API keys and tokens out of files and chat with Demurely secret references. Use when a task needs a new key or token from the user, when choosing where in 1Password it goes, when a CLI in Python, Node or Go should read references, or when a reference does not resolve.
---

1. Identify the host's configuration entry point, target runtime and existing
   precedence. Read templates and source only. Never open live secret files.
2. Follow the installation examples in README.md. Use examples/providers.md
   to provision with a hidden prompt or an authorized vault interface.
   Never request a token in chat or put it in command arguments.
3. Replace individual secret literals with references in a template. Preserve
   ordinary settings and the existing shell override contract. Enable only
   required providers. Keep credentials out of source control and logs.
4. Use mapping or lazy reads in CLI handlers. Avoid changing global state
   unless the app relies on environment variables.
5. Verify with synthetic fixtures and demurely check. Check effective user,
   mount, provider policy and session state without printing secret values.
   Only report variable names and error codes. Do not run resolve to a terminal.

## Ask for a new key

When a task needs a key that the user has to create, work out where it goes and
tell them. Do not ask them to paste it in chat.

```
op-cli://<vault>/<platform>-<project>-<purpose>/credential
```

- Lowercase each part and turn every run of other characters into one hyphen.
  `OpenRouter` for the evals of `my-app` is `openrouter-my-app-eval`.
- The vault is the user's personal one. Its name depends on the plan: Private,
  Personal or Employee. Ask if you do not know it. Use a shared vault only when
  other people or machines need the key.
- `op account list` shows the accounts. With more than one, the reference does
  not say which is meant: name the account to the user, and set `OP_ACCOUNT` to
  its address when you run the program. Without it the lookup fails with
  `ProviderUnavailable`.
- Make one key for each purpose, with the smallest scope and spending limit
  that does the job, so that it can be revoked alone.
- `credential` is the field of 1Password's API Credential item type.

1. Tell the user the full reference, the item type, and the scope and limit to
   give the key. They create the item in the 1Password app.
2. Put only the reference in the env file or the command, for example
   `API_KEY=op-cli://Private/openrouter-my-app-eval/credential`.
3. Run the program with `demurely --op-cli run -- <command>`. 1Password may ask
   the user to approve it, so say that first.

If the name is taken, stop and ask. Never overwrite an item, and never reuse a
key that was made for something else. Names are not secret: keep them readable
and do not hash them, so that the user can tell which key to revoke.
