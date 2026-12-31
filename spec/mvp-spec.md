# kred MVP spec

Status: draft v0.8. Executable by an agent in milestone order. Stop at each HUMAN GATE.

## 0. Summary

`kred` is a Rust CLI, with Python bindings to follow, that exposes secret records through `kred://` URIs. It supports multiple backends behind one interface: keeper (personal account, through Keeper Commander), local, and in-memory.

One daemon owns every vault. The CLI and the Python bindings are its clients.

```
kred (CLI) ───────┐
Python bindings ──┤ Unix socket, same UID only
                  ▼
            kred daemon (Rust)
            ├─ grants, timeouts, cache, audit log
            ├─ memory backend
            ├─ local backend (encrypted file)
            └─ keeper backend ── socket pair ── keeper worker (Python, Commander) ── Keeper
```

The first release is Keeper-only, headed, and read-only (gate G3). Later milestones add writes, the local store, headless use, and Python.

### 0.1 Anticipated example uses

Host config (`~/.config/kred/config.toml`), set once per host:

```toml
[backends.keeper]
python = "/home/me/.local/share/kred/keeper-worker/.venv/bin/python"

[vaults."MyCo/prd"]
backend = "keeper"
root = "MyCo/prd"
```

#### Example 1: Push a payload

```bash
kred auth --vault MyCo/prd
kred create 'kred://MyCo%2Fprd/Acme%20API' --prompt
```

At the prompt, enter one `key=value` per line and finish with an empty line. Input is not echoed. Each accepted line is confirmed with its value masked:

```
app_id=********
app_cred=********
```

`kred create` also accepts JSON from a file or a pipe with `--from-json`. Use `kred update` when the record already exists.

#### Example 2: Fetch the payload

```bash
kred get 'kred://MyCo%2Fprd/Acme%20API'
```

On a TTY, the values are masked:

```json
{"app_id":"********","app_cred":"********"}
```

To print the values on a TTY, pass `--mask=off`:

```bash
kred get --mask=off 'kred://MyCo%2Fprd/Acme%20API'
```

Values are unmasked by default when stdout is piped or redirected. Unmasked output has the same shape as `--from-json` input.

#### Example 3: Map the payload to environment variables

`kred.toml` in the project directory:

```toml
[env]
ACME_APP_ID = "kred://MyCo%2Fprd/Acme%20API#app_id"
ACME_APP_SECRET = "kred://MyCo%2Fprd/Acme%20API#app_cred"
```

Approve the manifest. This is needed once, and again after any change to the file:

```bash
kred allow
```

#### Example 4: Run a deployment with `kred run`

```bash
kred auth --ttl 1h
kred run -- ./deploy.sh
```

With no `--vault`, `kred auth` unlocks only the records that `kred.toml` names. `deploy.sh` sees `ACME_APP_ID` and `ACME_APP_SECRET`.

#### Example 5: Load the variables from `.envrc`

```bash
watch_file kred.toml
kred_out="$(kred env)" || exit 1
eval "$kred_out"
unset kred_out
```

The output is captured before `eval` because `eval "$(kred env)"` succeeds even when `kred env` fails. `exit 1` makes direnv itself fail. With `return 1`, `direnv exec` runs the command without the variables. The code belongs in `.envrc` because direnv doesn't check files that `.envrc` sources.

`.envrc` and `kred.toml` contain no values, so both can be committed. After unlocking, or after rotating a credential, run `direnv reload`. If you rotated it outside `kred`, run `kred auth` first.

## 1. Scope

In scope:
- Key-value access to records by name, as JSON or as single field values.
- The `kred://` URI scheme (section 3).
- A daemon that owns all vaults, with scoped, expiring access (section 7).
- Environment injection from an approved manifest (section 5).
- Backends, one at a time: memory, keeper (personal account), local.
- Masking on a TTY by default, and an audit log.
- Python bindings.

Out of scope:
- Commits and timestamps (`@rev`).
- Templating.
- Per-path permissions for other users. Keeper enforces sharing; `kred` stores no sharing rules.
- Backends other than the three above.
- Windows support.
- Pushing secrets to deployment platforms.
- Running as a network service.

## 2. Preconditions and gates

- **G1 (HUMAN GATE, M0).** A person logs in to Keeper at the terminal. The spike must then show that a long-running process using the Commander library can:
  1. resume its own persistent login, with its own config path and device registration, without a password;
  2. list and read records by folder;
  3. create, update, move, and delete records in a dedicated test folder.
- **G2 (HUMAN GATE, M0).** Using the `keeper` CLI and the worker on the same machine must not invalidate either login.
- **G3 (HUMAN GATE, after M4). First release.** The owner uses `kred` daily before work continues. The order of later milestones may change here.
- Toolchain: Rust 1.88 or later. The Keeper worker needs Python 3.10 or later and `keepercommander`, installed from a hash-pinned lockfile in a checkout. The PyPI package pins only the version of `keepercommander`.

If G1 or G2 fails, stop and report. Do not change the backend without a revised spec.

## 3. URI

```
uri      = "kred://" vault [ "/" ( uid-ref / path ) [ "#" field ] ]
uid-ref  = "~" 1*( ALPHA / DIGIT / "-" / "_" )      ; selects a record by backend ID
path     = name *( "/" name )
vault    = name
name     = first *( first / "~" )
first    = ALPHA / DIGIT / "-" / "." / "_" / pct-encoded
field    = field name (section 4), never percent-encoded
```

Encoding:
- The canonical form percent-encodes every UTF-8 byte of a name except `A-Z a-z 0-9 - . _ ~`, with uppercase hex digits. A `~` at the start of a name is also encoded, as `%7E`. Nothing else is encoded, so each record path has exactly one canonical spelling.
- Parsing order: cut at the first `#`, split the rest on `/`, then percent-decode each part. Empty parts, a trailing `/`, a bad `%` sequence, and invalid UTF-8 are errors.
- Names are stored and displayed decoded. `kred ls --uri` prints canonical, percent-encoded URIs.

Names:
- The first part is the vault. Middle names are folders. The last is the record name.
- Any name may contain `/`. The vault `MyCo/prd` is written `MyCo%2Fprd`. Users who prefer not to encode can name it `myco-prd`.
- Record names must be unique within a folder. `create` rejects duplicates. If duplicates already exist, reads fail with AMBIGUOUS and list the `~uid` candidates.

Typed input:
- On the command line, names after the vault may be typed unencoded, except for `#`, `%`, and a `~` at the start.
- The path is first read as written, with every `/` as a separator. If that names a record, it is used. Only if it doesn't, `kred` tries reading some `/` characters as part of a name. One match is used. More than one fails with AMBIGUOUS and lists the canonical candidates.
- The vault name itself must be encoded. If `kred://MyCo/prd/...` fails with UNMAPPED_VAULT and a configured vault name matches the start of the path, the error suggests `kred://MyCo%2Fprd/...`.
- Manifests accept canonical URIs only, and read them only as written, so their meaning can't change when a folder is added.

### 3.1 Host configuration

- **Location:** `$XDG_CONFIG_HOME/kred/config.toml`, defaulting to `~/.config/kred/config.toml`. The file is per host.
- **Permissions:** mode 0600 and owned by the current user. `kred` refuses to run otherwise.
- **Vaults:** each `[vaults.NAME]` table names a backend and its options. An unlisted vault fails with UNMAPPED_VAULT, and the error shows the table to add. There are no built-in vaults.
- **Keeper vaults:** `root` is required. It is a folder path with the same encoding as a URI path, so `MyCo/prd` means folder `prd` inside folder `MyCo`. Use `root = ""` for the whole Keeper vault.
- **Keeper worker:** `[backends.keeper] python` is the absolute path of the worker's Python interpreter. Without it, `kred` uses the `python` in its own directory, which is where the PyPI package puts both. If there is none, a command that needs the worker fails.
- **CLI defaults:** `[defaults] mask` is `auto`, `on`, or `off`. If absent, `auto` applies. The `--mask` flag overrides it.
- Unknown keys are errors.

Example:

```toml
[defaults]
mask = "auto"

[backends.keeper]
python = "/home/me/.local/share/kred/keeper-worker/.venv/bin/python"

[vaults.personal]
backend = "keeper"
root = ""

[vaults."MyCo/prd"]
backend = "keeper"
root = "MyCo/prd"

[vaults."MyCo/dev"]
backend = "keeper"
root = "MyCo/dev"

[vaults.scratch]
backend = "memory"
```

`root` is an access boundary. Every operation carries a vault name, and the daemon and the Keeper worker both refuse any record or destination folder outside that vault's root, including `~uid` references. The error is NOT_FOUND.

A root may be inside another, as `MyCo/prd` is inside `personal` here. Records in the inner root then belong only to the inner vault, so unlocking `personal` doesn't unlock `MyCo/prd`. `kred config check` reports this.

### 3.2 Record scope

A record holds what authenticates a client to a service, plus the identifiers that must travel with it. A field belongs in a record if it passes either test:

1. **Authentication:** it is needed to authenticate, or its leak alone would enable access.
2. **Coupling:** it must change when the credential changes.

Anything else is configuration and belongs outside `kred`.

| Field | In a record? | Reason |
|---|---|---|
| Token, password, API secret | Yes | Authentication |
| Username for a remote service | Yes | Authentication |
| Private app ID | Yes | Authentication |
| Public app ID | Yes | Coupling: it pairs with a secret |
| Hostname or URL, if the credential works only there | Yes | Coupling |
| Hostname or URL, if the credential works across hosts | No | Varies by environment, not by credential |
| Timeouts and other options | No | Configuration |

## 4. Data model

A `Record` consists of:
- `name`: unique within its folder.
- `vault` and `folder`: the vault name, and an array of decoded folder names.
- `fields`: a map of field name to value.
- `uid`: opaque backend ID.

Input and output carry only the field map:

```json
{"login": "my-application-id-123", "password": "<secret>", "project": "whoville backup"}
```

Schema (`schemas/record.schema.json`):

```json
{
  "type": "object",
  "propertyNames": {"pattern": "^[A-Za-z_][A-Za-z0-9_.]*$"},
  "additionalProperties": {
    "oneOf": [
      {"type": "string"},
      {"type": "array", "items": {"type": "string"}, "minItems": 2}
    ]
  }
}
```

Rules:
- Empty fields are omitted from output, including from `kred ls`. `null` is rejected on input.
- `update` changes only the fields given. `--unset FIELD` removes one. Data that `kred` doesn't map is preserved.
- `create` and `update` reject the value `********`, so masked output can't overwrite a credential.
- Values are never accepted on argv, which leaks into shell history and the process list.

### 4.1 Mapping from Keeper records

Only Keeper's current typed records are supported. Others are not listed.

The field name comes from the label of each entry in `fields[]` and `custom[]`, or from its type (`login`, `password`, `url`, ...) if there is no label:
- A label that is already a valid field name (section 4) is used unchanged, including its case.
- Any other label is lowercased, each run of characters outside `a-z0-9` becomes `_`, and leading and trailing `_` are removed. If the result starts with a digit, `_` is added in front. If the result is empty, the type is used.
- A `custom[]` name that collides with a built-in name becomes `custom.<name>`. Two fields that still share a name fail with CONFLICT when either is read or written.

Other rules:
- Keeper values are arrays. No elements means the field is empty. One string becomes a string. Several strings become an array.
- Values that aren't strings (for example `passkey` or `host` objects) are listed by name but can't be read or written. Reading one fails with UNSUPPORTED. Reading the whole record omits them and names them in a warning on stderr.
- Build folders from UIDs and parent UIDs, never by splitting path strings.
- `kred create` makes records of type `login`. Fields that type doesn't define go in `custom[]`, with the input name stored unchanged as the label. Input names that start with `custom.` are rejected.

### 4.2 Errors

Errors go to stderr as JSON. They never contain values, tracebacks, or Commander's exception text.

```json
{"error": {"code": "AUTH_REQUIRED", "message": "...", "hint": "kred auth", "candidates": []}}
```

| Exit | Code | Meaning |
|---|---|---|
| 0 | | Success |
| 1 | INTERNAL | Unexpected failure |
| 64 | USAGE | Bad arguments or input |
| 80 | NOT_FOUND | No such record or field |
| 81 | AUTH_REQUIRED | No current grant covers the request |
| 82 | DENIED | The backend refused access |
| 83 | CONFLICT | Duplicate, or changed elsewhere |
| 84 | AMBIGUOUS | More than one match |
| 85 | UNMAPPED_VAULT | Vault not in the host config |
| 86 | NOT_ALLOWED | Manifest not approved |
| 87 | UNSUPPORTED | The backend or field type can't do this |
| 88 | BACKEND | Backend or network failure |

## 5. Field-to-environment mapping

`kred.toml` maps environment variable names to canonical URIs:

```toml
[env]
B2_APP_ID = "kred://personal/Secrets/My%20API%20Credentials#login"
DB_PASSWORD = "kred://personal/Work/db%20prod#password"

[expand]
"kred://personal/Secrets/My%20API%20Credentials" = "B2_"   # B2_LOGIN, B2_PASSWORD, B2_PROJECT
```

- `[expand]` adds every field of a record as the prefix plus the uppercase field name, with `.` replaced by `_`. An `[env]` entry overrides an expanded one. Any other collision is an error.
- Discovery uses the nearest `kred.toml` in the working directory or its parents. Files are never merged. `--manifest PATH` overrides discovery. Errors name the file used.
- Unknown top-level tables and keys are errors.
- A missing field, or a value that isn't a single string, is an error. In `[expand]`, that includes fields that can't be read, but not empty fields or fields that `[env]` overrides.
- An `[expand]` prefix can't be empty.

Variable names must match `[A-Za-z_][A-Za-z0-9_]*`, checked after expansion. These names are always rejected, because they can change what code runs: `PATH`, `IFS`, `ENV`, `BASH_ENV`, `PROMPT_COMMAND`, `LD_*`, `DYLD_*`, `PYTHON*`, `PERL5*`, `RUBYOPT`, `RUBYLIB`, `NODE_OPTIONS`, `NODE_PATH`, `JAVA_TOOL_OPTIONS`. The list can't be complete. Reading a manifest before approving it is the real protection.

### 5.1 Manifest approval

A manifest from a cloned repository could request any mapped vault, so it must be approved before use.

- `kred allow [PATH]` lists every variable and URI in the manifest, and where each vault is, and asks for confirmation. An `[expand]` entry is shown as its prefix and record, because its fields aren't known yet. It requires a TTY. It records the file's real path and SHA-256 in `$XDG_STATE_HOME/kred/allowed/`.
- `kred deny [PATH]` removes the approval. Both commands also drop the manifest's grant.
- `auth` (without `--vault`), `run`, and `env` fail with NOT_ALLOWED if the manifest is unapproved or has changed. This applies to `--manifest` too.
- Each command reads the file once, and hashes and parses the same bytes.

### 5.2 Commands

- `kred run -- CMD...` resolves every variable, then replaces itself with `CMD` using `exec`. Signals and exit status are therefore the command's own.
- `kred env` prints shell-quoted `export` lines, or `set -gx` lines with `--shell fish`. It resolves everything before printing anything. It refuses to write to a TTY unless `--mask=off` is given.
- Neither command ever outputs or injects masked values.

## 6. CLI

| Command | Behavior | Milestone |
|---|---|---|
| `kred auth [--vault NAME]... [--manifest PATH] [--idle 15m] [--ttl 8h]` | Unlock the manifest's records, or whole vaults (section 7.1). | M3 |
| `kred lock` | Drop all grants and stop the daemon. | M3 |
| `kred status` | Show current grants, their expiry, and versions. | M3 |
| `kred ls [URI] [--uri]` | With no URI, list configured vaults and their backends; memory vaults are marked `(ephemeral)`. With a URI, list record and field names. | M3 |
| `kred get URI` | Print a record as JSON, or a `#field` as its bare value. | M3 |
| `kred allow [PATH]`, `kred deny [PATH]` | Approve a manifest, or remove its approval. | M3 |
| `kred run [--manifest PATH] -- CMD...` | Section 5.2. | M3 |
| `kred env [--manifest PATH] [--shell sh\|fish]` | Section 5.2. | M3 |
| `kred config check` | Validate the host config and worker path, and the manifest if one is found. Report effective defaults and overlapping roots. Reads no values. | M3 |
| `kred create URI (--prompt \| --from-json FILE\|-)` | Create a record. | M5 |
| `kred update URI [--prompt \| --from-json FILE\|-] [--unset FIELD]...` | Change fields. | M5 |
| `kred delete URI`, `kred purge URI` | Move to trash, or delete permanently. | M6 |
| `kred logs [--since DURATION] [--event NAME]` | Read the audit log. | M10 |

Masking applies to `kred get`:
- `--mask auto|on|off`. `auto` masks only when stdout is a TTY.
- A masked value is always `********`, whatever its length.

A `#field` value ends with a newline only on a TTY. Piped or redirected, it is exact.

On a TTY, control characters and bidirectional overrides in names and values are shown escaped. Piped values are exact.

### 6.1 Prompt input

`--prompt` reads `key=value` lines from the terminal until an empty line.

- The line splits at the first `=`. The value may contain further `=` characters.
- No spaces around `=`, and none at the start or end of the line.
- Input is literal. Quotes, backslashes, and `%` sequences are ordinary characters and are not decoded.
- The key must be a valid field name. An empty value or a repeated key is an error.
- Input is not echoed. An accepted line is confirmed as `key=********`.
- A bad line is rejected with the rule it broke, without repeating the line, and can be re-entered. Nothing is written until the empty line. Ctrl-C writes nothing.
- It requires a TTY. Use `--from-json` for scripts, multi-line values, and values with leading or trailing spaces.

## 7. Daemon

The daemon is the `kred` binary running in the background. `kred auth` starts it. It exits after 10 seconds with no grants and no connections.

- **Socket:** `$XDG_RUNTIME_DIR/kred/kred.sock`. If that variable is unset, `/tmp/kred-$UID/kred.sock`, and `kred auth` prints the path. The socket is mode 0600.
- **Directory:** created with mode 0700. If it already exists and is a symlink, has another owner, or has another mode, fail. Never repair it.
- **Peer check:** both sides verify that the other has the same UID before sending anything (`SO_PEERCRED` on Linux, `getpeereid` on macOS).
- **Single instance:** there is one daemon per user. It holds a lock on `$XDG_STATE_HOME/kred/daemon.lock` for its lifetime, and writes its socket's directory there, so that clients find it whatever their `XDG_RUNTIME_DIR` is. It replaces a stale socket only while holding the lock.
- **Protocol:** length-prefixed JSON. Requests carry a protocol version, ID, operation, and vault. Operations: `grant`, `revoke`, `lock`, `status`, `list`, `get`, `resolve`, `create`, `update`, `delete`, `confirm`, `purge`. A version mismatch is an error that says to run `kred lock`. The messages for `lock` and `status` never change, so both work across versions.
- **Cache:** the daemon keeps record names for each unlocked vault, and values for records it has fetched. It refreshes every 5 minutes, and after each write. A refresh builds a new snapshot and swaps it in, so reads never see a partial vault.
- **Performance target:** warm `kred get` under 0.5 s at p95.

### 7.1 Grants

A grant is permission to use part of a vault for a limited time. Every read or write needs one.

| Command | Grant covers | Operations |
|---|---|---|
| `kred auth` | The records named by the approved manifest | Read |
| `kred auth --vault NAME` | All records in that vault | All |

- With no manifest and no `--vault`, `kred auth` fails with USAGE.
- Each grant expires after `--idle` without use (default 15m), or `--ttl` after it was issued (default 8h).
- A new grant re-reads the host config, and drops grants for vaults whose root has changed.
- Running `kred auth` again adds a grant. For the same vault or manifest path, it replaces the old one. It also fetches changes made elsewhere.
- A manifest grant covers the exact URIs of the manifest's records, read only as written. If several grants cover a request, the one with the fewest records is used, and only its idle timer is reset.
- A changed manifest needs `kred allow`, then `kred auth`.
- Grants apply to the whole user session, not to one shell or project. A process running in a dev project can use a prd grant that is still active elsewhere. Use `kred lock` or a short `--ttl` to limit this.

### 7.2 Keeper worker

The worker is a Python process that wraps Commander. It is single-threaded, and only the daemon talks to it.

Login:
1. `kred auth` starts the worker on the user's terminal, in its own process group, connected to one end of a socket pair.
2. Commander resumes its persistent login, or prompts for the password, 2FA, or device approval.
3. The worker calls `setsid()` and points its standard streams at `/dev/null`. `kred auth` passes the other end of the socket pair to the daemon with `SCM_RIGHTS`.
4. The worker exits when the daemon closes the connection, even during a request. That happens when no Keeper grants remain, or when a request takes more than 2 minutes.

Rules:
- Start it with Python's `-I` flag, working directory `/`, and an allowlisted environment: `HOME`, `USER`, `LANG`, `TERM`, `XDG_RUNTIME_DIR`, `DBUS_SESSION_BUS_ADDRESS`.
- It uses its own Commander config path, `$XDG_STATE_HOME/kred/keeper/config.json`, and its own device registration.
- Session credentials must be in the OS keychain. Commander falls back to writing them in plain text to its config file when the keychain is unavailable. The worker checks the keychain before login and checks the file after. If credentials are in the file, it deletes the file and fails.
- A record that Keeper also shows in a folder outside the vault can be read but not changed (DENIED).
- If Keeper limits the request rate, fail. Commander would otherwise wait for minutes.
- Never call Commander's `logout`, which would end the persistent login. Never enable its debug option.
- If the Keeper session expires, try one non-interactive resume. If that fails, drop the Keeper grants and return AUTH_REQUIRED.
- The `Commander Service Mode Config` record is never listed or returned.

### 7.3 Local store (M7)

The daemon opens the store and holds its key, so grants, `lock`, timeouts, and auditing apply to it as they do to Keeper.

```toml
[vaults.local]
backend = "local"
path = "~/.local/share/kred/local.enc"
key = "gnome-keyring"          # or "passphrase"
```

- `gnome-keyring` reads the key from the login keyring, without a prompt while it is unlocked. The keyring normally stays unlocked until logout, not screen lock.
- `passphrase` derives the key with argon2id. `kred auth` prompts for it.
- One file, mode 0600, encrypted with XChaCha20-Poly1305 and a new random nonce for every save. The header (format version, store ID, key-derivation parameters, salt, nonce) is authenticated.
- Argon2id parameters: 64 MiB, 3 passes, 4 lanes, 128-bit salt. Reject out-of-range parameters in a file before using them.
- Writes are atomic: temporary file, fsync, rename. The temporary file contains only ciphertext.
- Keys never come from environment variables.

### 7.4 Headless use (M8)

Use over SSH, where no keyring is available.

- `kred auth --headless` prompts for the local store passphrase, a Keeper login, or both, depending on the vaults requested.
- **Unresolved:** Commander stores its device token, private key, and session-resume code in a plain file when no keychain exists. M8 must either keep these in memory only, or keep only the device token and key in a 0600 file. Report the options for a human decision before building it.
- Until then, resolve values on the laptop and send them to the host.
- Cron and CI are not supported, because they can't answer a prompt.

## 8. Backend trait

```rust
pub trait Backend {
    fn sync(&self) -> Result<()>;                       // fetches changes made elsewhere
    fn list(&self, root: &[String]) -> Result<Vec<Summary>>;
    fn get(&self, root: &[String], uid: &str) -> Result<KeeperRecord>;
    fn create(&self, root: &[String], folder: &[String], name: &str, record: KeeperRecord) -> Result<()>;  // creates missing folders
    fn update(&self, root: &[String], uid: &str, fields: &Fields, unset: &[String]) -> Result<()>;
    fn trash(&self, root: &[String], uid: &str) -> Result<String>;  // returns the name it has in the trash
    fn purge(&self, root: &[String], uid: &str) -> Result<()>;
}
```

- `root` is the vault's root folder. A backend refuses anything outside it.
- Every backend stores a record in Keeper's form, so the field mapping (section 4.1) applies to all of them.
- The memory backend lives in the daemon. Its contents last until the daemon exits, which is 10 seconds after the last grant ends.
- `kred delete` moves the record to `_trash/<original folder path>/` inside the vault's root, and adds the UID to the name if it is already taken. `get`, `run`, and `env` refuse records in `_trash/`, and `ls` still lists them.
- `kred delete` is refused (DENIED) if the record is in more than one Keeper folder, or if the move would take it out of a shared folder, or into one.
- `kred purge` works on any record of the vault, in the trash or not. It requires the record's name typed on a TTY. The daemon purges only with a token that it gave out for that record. A token works once, for 5 minutes.
- In Keeper, only the record's owner can purge it, and it is deleted for everyone it is shared with. A refusal by Keeper is an error. The output of `kred purge` says that Keeper may keep the record and its history, and that a leaked credential must be rotated at its issuer.

## 9. Repository

Tooling and conventions follow the `sdigest` repo.

```
Cargo.toml              # one crate: package, library and binary `kred`
justfile                # developer and CI tasks
src/                    # URI, config, record model, daemon, CLI
keeper-worker/          # Python package, pyproject.toml, hash-pinned lockfile
schemas/                # JSON schemas
spec/                   # mvp-spec.md (this file), DECISIONS.md, FINDINGS.md
doc/                    # design.md, written during implementation to describe what exists
tests/                  # end-to-end tests, and a stand-in for Keeper's server
```

The Python bindings (M9) become a `python` feature of the same crate.

The PyPI package `kred` is one wheel with the binary and the Keeper worker. The crate has only the binary. From a checkout, install both with `just install`, then set `[backends.keeper] python`.

## 10. Milestones

Each milestone ends with passing tests and a commit.

- **M0 Spike (G1, G2).** Test Commander as section 2 describes. Use only a dedicated test folder, and clean it up. Record in `spec/FINDINGS.md`: APIs used, load and sync times, answers to section 13, and whether a session ends when its process exits without `logout`.
- **M1 Core.** URI, host config, manifest, record model, Keeper field mapping.
  - Accept: URI round-trip property tests; invalid input rejected with a position; one canonical spelling per path; a create-then-get property test over valid payloads; mapping tests from synthetic fixtures for missing labels, labels that aren't valid names, duplicate names, non-string values, and multiple values.
- **M2 Daemon with the memory backend.** Socket, protocol, grants, cache, audit log (section 11.2).
  - Accept: tests for idle and TTL expiry, a foreign UID in each direction, a pre-existing bad socket directory, a stale socket, two simultaneous starts, a version mismatch, and access outside a grant. The canary test passes.
- **M3 CLI on the memory backend.** The commands marked M3. Tests add records through the protocol.
  - Accept: tests for every exit code; masking by TTY and flag; `run` passes through exit status and signals; values with spaces, quotes, `$`, and newlines survive `env`; the Example 5 snippet fails when `kred env` fails; a changed manifest is refused; invalid and rejected variable names are refused.
- **M4 Keeper backend, read-only.** Worker, login handoff, `root` enforcement.
  - Accept: live tests for `auth`, `ls`, `get`, `run`; warm `kred get` p95 under 0.5 s; a `~uid` outside `root` is NOT_FOUND; login fails if the keychain is unavailable, and leaves no credentials on disk; a planted `json.py` in the working directory is not imported. Write the README with install steps and known limitations.
- **G3 First release.**
- **M5 Create and update.** Memory and Keeper. Includes `--prompt`.
  - Accept: unmapped Keeper data survives an update; an edit made elsewhere gives CONFLICT, not data loss; each prompt rule has a test; prompted values never reach the terminal.
- **M6 Delete and purge.**
- **M7 Local store.** Section 7.3, including both key sources.
  - Accept: a changed byte anywhere in the file fails to open; killing the process during a write leaves the previous file intact; a wrong passphrase fails cleanly.
- **M8 Headless use.** Section 7.4.
- **M9 Python bindings.** A client of the daemon.
- **M10 `kred logs`.**

## 11. Security requirements

- Secret values never appear in argv, logs, error messages, or temporary files.
- Rust code holds secrets in `zeroize` and `secrecy` types. `Debug` output is redacted.
- The daemon, CLI, and worker set `PR_SET_DUMPABLE` to 0 on Linux and `RLIMIT_CORE` to 0 at startup.
- There is no TCP listener.

### 11.1 Threat model

**Protects against:**
- Secrets committed to git or kept in plain-text config files.
- Other local users, through socket permissions and UID checks.
- Sessions left unlocked, through idle and TTL expiry.
- A cloned repository that requests secrets, sets dangerous variables, or plants Python modules.
- Accidental access to one vault or environment while working in another, within the limit described in section 7.1.

**Does not protect against:**
- A compromised user account. Any process running as the user, including an AI agent, can use an active grant, run `kred auth` where the login resumes without a password, edit the config or approvals, edit the audit log, or copy the Keeper login from the keyring.
- Root, or several people sharing one UID. Don't use `kred` on shared accounts.
- Whatever an approved command or its children do with their environment. Same-UID processes can also read it from `/proc/<pid>/environ`.
- Values loaded by direnv, which stay in the shell and pass to every later child. Prefer `kred run` for production.
- Terminal scrollback, redirected output, and agent transcripts.
- Values lingering in the Python worker's memory, which can't be reliably erased, or in swap.
- A compromised Keeper service or Commander package. The lockfile pins hashes but doesn't vet the code. An install from PyPI doesn't use the lockfile.
- Old copies of the local store in backups, which the old key still opens.
- A lost laptop with a valid Keeper login. Revoke the device in Keeper.

### 11.2 Logging

The daemon adds JSON lines to `$XDG_STATE_HOME/kred/audit.jsonl` (directory 0700, file 0600): grants issued, denied, dropped, and expired; `lock`; every read and write. `kred allow` and `kred deny` add their own lines. The log is always on.

```json
{"ts":"2026-12-30T18:24:01Z","event":"get","uri":"kred://personal/Secrets/My%20API%20Credentials#password","manifest":null,"result":"ok","latency_ms":41,"client_pid":48211}
```

- `result` is `ok` or an error code. `manifest` is the manifest whose grant was used.
- Never log values, passphrases, tokens, keys, or backend responses.
- Rotate at 10 MB. Keep 5 files, for at most 90 days.
- If an audit write fails, refuse writes to vaults, and allow reads with a warning.

**Canary test:** put a synthetic secret through every operation, then check that it appears in no log, error, or debug output.

## 12. Naming

- The crate, library, binary, Python distribution, Python module and URI scheme are all named `kred`.
- `kred` was free on crates.io and PyPI on 2026-12-30. Check again before publishing, and check whether another package provides a `kred` Python module.

## 13. Open questions for M0

- Does a session end when the worker exits without `logout`?
- Is the persistent-login setting per device or for the whole account?
- Can `#` and `/` appear in Keeper record titles and folder names, as the server sees them?
- Does moving a record change who it is shared with?
- Can the worker hand over its terminal and detach as section 7.2 describes?

## 14. Operating rules for the executing agent

- Execute milestones in order. Stop at G1, G2, and G3. Exception: the first prototype is a CLI that reads and writes Keeper records, built from the parts of M0 to M5 that it needs. `DECISIONS.md` lists what it defers.
- Before starting a milestone, settle its entries in `spec/OPEN-FINDINGS.md`.
- If the spec is ambiguous, choose the option with the least behavior, record it in `spec/DECISIONS.md`, and continue. If the choice affects security or a file format, stop and ask.
- Do not add features outside section 1.
- Use synthetic values in tests and fixtures. Never print real secrets.

## 15. Questions and proposed features

Nothing in this section is in the MVP.

### 15.1 Questions

- **Deployment environments.** How does one project switch between local, dev, and prd? Today, use one manifest per environment, such as `kred.dev.toml` and `kred.prd.toml`, with `--manifest`. Profile tables in a single `kred.toml` could be added later without breaking existing files, because unknown tables are errors now.

### 15.2 Proposed features

- **Service definitions.** A library of known services, defined in YAML and validated by JSON Schema. Each lists required and optional fields and suggested variable names, with a source link and a last-verified date. Each authentication method is its own definition, such as `github.pat`. Users can add their own. `kred create --service` would check input against the definition.
- **Default mappings.** `include_default_mapping` would apply a service definition's suggested variable names. It would be set in `[defaults]` in the host config and overridden per manifest. Default `false`.
- **Field sensitivity.** A required annotation on each field in a service definition, such as `x-kred-sensitivity: secret`. `secret` fields are masked, `identifier` fields are not, and `config` fields are rejected.
- **Metadata output.** `kred get --meta` would add a `_meta` key with the URI, name, folder, UID, and a timestamp.
- **Per-use confirmation.** A vault option that asks for approval each time a manifest or command uses the vault.
- **Leases.** Short-lived, narrowly scoped tokens for cron and CI.
- **More backends.** 1Password, AWS Secrets Manager, and an age-encrypted file.
