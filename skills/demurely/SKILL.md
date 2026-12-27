---
name: demurely
description: Integrate Demurely into Python, Node or Go CLIs and diagnose secret reference resolution.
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
