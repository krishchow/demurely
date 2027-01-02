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
op-cli://<vault>/<platform>-<project>-<purpose>/credential     1Password
vault://<mount>/<platform>-<project>-<purpose>#credential      Vault or OpenBao, KV v2
```

- Lowercase each part and turn every run of other characters into one hyphen.
  `OpenRouter` for the evals of `my-app` is `openrouter-my-app-eval`.
- In 1Password the vault is the user's personal one. Its name depends on the plan: Private,
  Personal or Employee. Ask if you do not know it. Use a shared vault only when
  other people or machines need the key.
- `op account list` shows the accounts. With more than one, the reference does
  not say which is meant: name the account to the user, and put
  `OP_ACCOUNT=<its address>` beside the reference in the env file. Without it the
  lookup fails with `AccountRequired` and 1Password never asks. Versions up to
  0.3.0 say `ProviderUnavailable` and need it before the command instead.
- Make one key for each purpose, with the smallest scope and spending limit
  that does the job, so that it can be revoked alone.
- `credential` is the field of 1Password's API Credential item type.

1. Tell the user the full reference, and the scope and limit to give the key.
2. Give them one line to paste, complete, with the reference and any
   `--account <address>` filled in. In Claude Code, `!` runs it in the session:

   ```
   ! pbpaste | python3 {{skill_dir}}/scripts/add_secret.py <reference> && pbcopy </dev/null
   ```

   Say the order, because copying the line replaces the key on the clipboard:
   paste the line, copy the key, then press Enter. It empties the clipboard once
   the key is saved. On Linux use `wl-paste` and `wl-copy --clear`, or `xclip`.

   Where there is no `!`, they run `python3 ... <reference>` in their own
   terminal, and it asks for the value without showing it. `!` cannot do that:
   nobody can type into it. Either way it never prints the value, refuses to
   change an existing secret and reads the new one back.

   Only the user runs this. Never run it yourself, put a value in a command or
   ask for one.
3. Put only the reference in the env file or the command, for example
   `API_KEY=op-cli://Private/openrouter-my-app-eval/credential`.
4. Run the program with `demurely --op-cli run -- <command>`. 1Password may ask
   the user to approve it, so say that first.

If the name is taken, stop and ask. Never overwrite an item, and never reuse a
key that was made for something else. Names are not secret: keep them readable
and do not hash them, so that the user can tell which key to revoke.

### In the browser

When the user can sign in to Vault or OpenBao on the web but has no token in the
terminal, and you have a browser tool that uses their signed-in Chrome, such as
localbrowser:

1. Get the address with `add_secret.py --page <reference>`. It needs only
   `VAULT_ADDR`. The form opens with the path filled in.
2. Open it there and bring the window to the front (`session_show`). Tell the
   user to enter the field name from the reference, usually `credential`, paste
   the value and press Save.
3. From then on do not read that page: no snapshot, screenshot or console. The
   value is in a plain text box and would reach you. End the session and wait
   for the user to say that it is saved.

The page where a platform shows a new key once is the same: open it, let the
user create and copy the key, and do not read it.
