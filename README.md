# kred

A command line and daemon that resolve `kred://` URIs to credentials in Keeper
and, later, other vaults.

**Status: early.** It reads and writes records in a personal Keeper vault.
[spec/FINDINGS.md](spec/FINDINGS.md) lists what has worked with a real Keeper
account. The rest is tested only against a stand-in for Keeper's server. Linux
only.

## Install

You need Rust, [`uv`](https://docs.astral.sh/uv/), [`just`](https://just.systems),
and an unlocked desktop keyring. Everything here stays in one Keeper folder,
`kred-test`, which the first `create` makes.

```sh
just install

mkdir -p ~/.config/kred
(umask 077; cat > ~/.config/kred/config.toml) <<EOF
[backends.keeper]
python = "$HOME/.local/share/kred/keeper-worker/.venv/bin/python"

[vaults.test]
backend = "keeper"
root = "kred-test"
EOF

kred auth --vault test                      # asks for your Keeper login
kred create kred://test/hello --prompt      # type key=value lines, then an empty line
kred get --mask=off kred://test/hello
```

`just install` copies the Keeper worker to `~/.local/share/kred/keeper-worker`, so
later changes in the checkout don't affect it. To upgrade, run `kred lock`, update
the checkout, and run `just install` again.

`kred auth` logs in as a new Keeper device, so Keeper may ask you to approve it.
The login is separate from the `keeper` command's.

## Use

```sh
kred ls                                     # vaults
kred ls kred://test                         # records and field names
kred get kred://test/hello                  # JSON; masked on a terminal
kred get kred://test/hello#key              # one value
kred create kred://test/a/b --from-json -   # JSON on stdin; makes folder a
kred update kred://test/a/b --prompt --unset old_key
kred delete kred://test/a/b                 # move to the vault's _trash folder
kred purge kred://test/_trash/a/b           # delete permanently; asks for its name
kred lock                                   # lock everything now
kred status                                 # what is unlocked, and for how long
kred config check                           # test the config, without logging in
```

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
kred allow                                  # shows what it asks for; again after any change
kred auth                                   # unlocks only these records, to read
kred run -- ./deploy.sh
```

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

- [spec/mvp-spec.md](spec/mvp-spec.md): requirements and milestones.
- [spec/DECISIONS.md](spec/DECISIONS.md): decisions and reasons, including what
  the prototype defers.
- [spec/FINDINGS.md](spec/FINDINGS.md): what is known about Keeper Commander.
- [spec/OPEN-FINDINGS.md](spec/OPEN-FINDINGS.md): review findings to settle, by
  milestone.

## Development

Tasks are `just` recipes, and CI runs the same ones.

```sh
just            # list recipes
just devready   # create .venvs and install git hooks
just cqa        # lockfile, lint and format checks
just test       # Rust, worker and end-to-end tests
just test-live  # tests against your real Keeper account
```

Only `just test-live` connects to Keeper, and CI never runs it. It needs the login
that `kred auth` saved, and persistent login turned on in Keeper, because it never
asks for a password. It logs in once, and makes one record in `kred-test`, in the
folder `kred-live-tests`. It then purges that record. The folder stays. It has its
own daemon, so it doesn't lock a `kred` that you are using.
