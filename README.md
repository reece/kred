# kred (ARCHIVED)

**NOTE: I discovered [fnox](https://fnox.jdx.dev/), which is much better than what I started here. I've switched to that. This repo is now archived.**

---

A command line and daemon that resolve `kred://` URIs to credentials in Keeper
and, later, other vaults.

**Status: early.** It reads and writes records in a personal Keeper vault.
[spec/FINDINGS.md](https://github.com/reece/kred/blob/main/spec/FINDINGS.md) lists what has worked with a real Keeper
account. The rest is tested only against a stand-in for Keeper's server. Linux
only.

## Install

You need [`uv`](https://docs.astral.sh/uv/) and an unlocked desktop keyring. Everything
here stays in one Keeper folder, `kred-test`, which the first `create` makes.

```sh
uv tool install kred

mkdir -p ~/.config/kred
(umask 077; cat > ~/.config/kred/config.toml) <<EOF
[vaults.test]
backend = "keeper"
root = "kred-test"
EOF

kred auth --vault test
kred create kred://test/hello --prompt
kred get --mask=off kred://test/hello
```

To upgrade, run `kred lock`, then `uv tool upgrade kred`.

The Python package contains the `kred` command and its Keeper worker, which is a
Python program. `kred` runs the worker with the Python installed beside it. The
crate, `cargo install kred`, has only the command. To use Keeper with it, install
the Python package in a virtual environment (Python 3.13 or later), and give that environment's Python
by its absolute path in the config:

```toml
[backends.keeper]
python = "/path/to/venv/bin/python"
```

For `kred create`, type `key=value` lines, then an empty line.

`kred auth` asks for your Keeper login. It logs in as a new Keeper device, so Keeper
may ask you to approve it. The login is separate from the `keeper` command's.

## Use

| Command | What it does |
| --- | --- |
| `kred ls` | List vaults |
| `kred ls kred://test` | List records and field names |
| `kred get kred://test/hello` | Print a record as JSON, masked on a terminal |
| `kred get 'kred://test/hello#key'` | Print one value |
| `kred create kred://test/a/b --from-json -` | Create a record from JSON on stdin, and folder `a` if needed |
| `kred update kred://test/a/b --prompt --unset old_key` | Add or change fields, and remove `old_key` |
| `kred delete kred://test/a/b` | Move to the vault's `_trash` folder |
| `kred purge kred://test/_trash/a/b` | Delete permanently, after asking for its name |
| `kred lock` | Lock everything now |
| `kred status` | Show what is unlocked, and for how long |
| `kred config check` | Test the config, without logging in |

- Vaults lock after 15 minutes without use, or 8 hours in any case. Change this
  with `--idle` and `--ttl` on `kred auth`.
- A `/` inside a name is written `%2F`.
- `root` is a boundary. Nothing outside that folder can be read or written
  through the vault. `root = ""` is the whole Keeper vault, except for folders
  that are the `root` of another vault.
- A vault with `backend = "memory"`, and no `root`, needs no Keeper login. Its
  records are gone when it locks, or soon after.
- Errors are JSON on stderr, with an exit status for each kind.
- Every use is logged, without values, in `~/.local/state/kred/audit.jsonl`.

## Environment variables

`kred.toml` in a project says which fields a command needs. It holds no values,
so it can be committed.

```toml
[env]
ACME_SECRET = "kred://test/hello#key"

[expand]
"kred://test/db" = "DB_"                    # DB_PASSWORD, and so on for each field
```

```sh
kred allow
kred auth
kred run -- ./deploy.sh
```

`kred allow` shows what the file asks for. Run it again after any change to the file.
`kred auth` then unlocks only these records, to read.

For [direnv](https://direnv.net), put this in `.envrc`. Run `direnv reload` after
`kred auth`. To keep a project unlocked all day, use `kred auth --idle 8h`.

```sh
watch_file kred.toml
kred_out="$(kred env)" || exit 1
eval "$kred_out"
unset kred_out
```

In fish, use `kred env --shell fish | source`.

## Limitations

- If persistent login is off in Keeper, `kred` asks for your password at each
  new login. It doesn't change that setting.
- While a vault is unlocked, any process running as you can use it. The worker
  then holds your whole Keeper vault in memory.
- Records in `_trash` can be listed and purged, but not read. To restore one,
  move it back in Keeper's app.
- `kred purge` deletes a record for everyone it is shared with, and only its
  owner can do it. Keeper may still keep its history. Rotate a leaked credential
  at its issuer.

## Documentation

- [spec/mvp-spec.md](https://github.com/reece/kred/blob/main/spec/mvp-spec.md): requirements and milestones.
- [spec/DECISIONS.md](https://github.com/reece/kred/blob/main/spec/DECISIONS.md): decisions and reasons, including what
  the prototype defers.
- [spec/FINDINGS.md](https://github.com/reece/kred/blob/main/spec/FINDINGS.md): what is known about Keeper Commander.
- [spec/OPEN-FINDINGS.md](https://github.com/reece/kred/blob/main/spec/OPEN-FINDINGS.md): review findings to settle, by
  milestone.

## Development

Tasks are `just` recipes, and CI runs the same ones.

| Command | What it does |
| --- | --- |
| `just` | List recipes |
| `just devready` | Create `.venv` folders and install git hooks |
| `just cqa` | Run lockfile, lint and format checks |
| `just test` | Run Rust, worker and end-to-end tests |
| `just build` | Build the crate and the Python package |
| `just test-wheel` | Install the built wheel, and run the end-to-end tests with it |
| `just test-live` | Run tests against your real Keeper account |

`just install` installs `kred` from a checkout. It needs Rust and
[`just`](https://just.systems). It puts the Keeper worker in
`~/.local/share/kred/keeper-worker`, with the exact dependencies in
`keeper-worker/uv.lock`, so later changes in the checkout don't affect it. Set
`python` to `.venv/bin/python` in that folder.

Only `just test-live` connects to Keeper, and CI never runs it. It needs the login
that `kred auth` saved, and persistent login turned on in Keeper, because it never
asks for a password. It logs in once, and makes one record in `kred-test`, in the
folder `kred-live-tests`. It then purges that record. The folder stays. It has its
own daemon, so it doesn't lock a `kred` that you are using.

To release, push a version tag without `v`, such as `1.2.3` or `1.2.3-rc.1`. The tag
is the only source of the version: `Cargo.toml` holds `0.0.0`, and CI writes the tag
into it. CI then tests, builds, and publishes the crate and the Python package with
trusted publishing, so no token is stored.
