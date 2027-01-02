# Demurely v1 contract

The JSON files define the reference envelope, provider-specific full-match
patterns, dotenv lexemes, default schemes and stable error names. The
[provider table](providers.md) is generated. All SDKs consume the same
[conformance cases](../../conformance/cases.json).

* Use an exact lowercase scheme and an opaque, nonempty target. No URI
  decoding or expansion. The ref+ prefix selects an explicitly allowed
  vals backend. A reference must occupy the entire value. Plain URLs pass
  through in dotenv unless strict mode is set. Direct resolution rejects
  unknown schemes. Never embed credentials in references.
* UTF-8 dotenv supports LF and CRLF, optional export, ASCII identifier keys,
  empty values and matching single or double quotes across lines. Within
  quotes, escape the matching quote or backslash with a backslash. A hash
  at the start or after horizontal space begins an unquoted comment.
  Fragments within references survive. Last assignment wins. No interpolation.
* Parse the file once per open. For each declared key, prefer the existing
  process value, including an empty string, unless override is enabled.
  Otherwise resolve the configured value once per lookup. Values returned by
  providers are terminal. Lazy reads only resolve requested keys. Eager loads
  do not mutate the environment on lookup failure. Synchronize concurrent
  environment mutations in the caller.
* Bytes preserve file contents. Text uses strict UTF-8 without stripping
  whitespace. Environment values cannot contain NUL. Missing and empty differ.
* Credential names must be single safe components. File references need
  absolute, trusted roots. Do not use attacker-writable directory trees.
  Files are reopened on every lookup. No caching or retry on failure.
* Provider errors are categorized when the backend permits it. Unclassified
  native and vals failures produce ProviderUnavailable. External operations
  default to five seconds. Timeout bounds the wait, and native prompts may
  outlive a call. Filesystem calls and user-provided providers need their
  own deadlines. Explicitly enabling a keyring allows OS interaction.
* Vault references name a KV v2 mount, a path and one string field, read at
  its latest version. The mount is the first path segment. VAULT_ADDR is an
  http or https origin. VAULT_TOKEN, or else VAULT_ROLE_ID and VAULT_SECRET_ID
  for an AppRole login, come from the process environment. Those three may be
  env, file or systemd references, subject to the same policy, and lose
  trailing newlines. Every lookup logs in again. Redirects and proxies are not
  used. A rejected login is AuthenticationRequired, a refused read is
  PermissionDenied and a sealed server is StoreLocked. All SDKs share the
  [Vault cases](../../conformance/vault.json).
* op-cli references run `op read` with the same target as an op reference, so
  they use whatever sign-in the 1Password CLI has: the desktop app, which may
  ask the user, a session or OP_SERVICE_ACCOUNT_TOKEN. OP_ACCOUNT chooses the
  account. It can be a plain value in the dotenv file that holds the reference,
  with the usual precedence, and then applies to that file only. With several
  accounts and no choice the error is AccountRequired.
  The CLI's cache is off and its trailing newline is left out. The
  wait is 60 seconds unless a timeout is set, because a person may have to
  answer. No terminal input is passed on. Its messages choose the error name and
  are never shown. op and op-cli are separate: neither falls back to the other.
  All SDKs share the [op-cli cases](../../conformance/op_cli.json) and
  [account cases](../../conformance/op_account.json).
* Python uses exceptions, Node rejects promises, Go returns comparable Code
  errors. Custom providers receive only the target and must never emit secrets
  in diagnostics. Go also passes the caller context. Providers are trusted code.
