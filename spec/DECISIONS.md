# Decisions

`mvp-spec.md` says what to build. This file says why. Add new decisions at the end.

## Made by the owner

| Decision | Reason |
|---|---|
| Minimal behavior by default, with options to add more. A default must suit about 95% of uses. An implied behavior must suit about 99% and have no downside. | Avoid surprises. |
| URIs name a vault, never a backend. Each host's config maps vaults to backends. An unmapped vault is an error, and there are no built-in vaults. | A URI is a stable name that needs a resolver. |
| Any name may contain `/`, encoded as `%2F`, including vault names. | It costs little. People who dislike encoding can use `-`. |
| One daemon manages all vaults. | One place for expiry, locking, and auditing. |
| One backend at a time. The first release is Keeper-only. | Narrow scope. |
| Plain `kred auth` unlocks only what `kred.toml` needs. | Least access. |
| Manifests need approval with `kred allow`. | Same model as direnv. |
| Input and output are plain key-value pairs, the same shape both ways. | Payloads should match a schema and round-trip. |
| `--prompt` takes strict, literal `key=value` lines. | Simple to type, nothing to decode. |
| The container is called a "record". | "Item" sounds like a field. "Secret" clashes with a field class. |
| Say "decoded", "percent-encoded", or "literal", never "raw". | "Raw" suggests bytes. |
| Variable names are not stored in vault records. | They belong to the project. |

## Made by Claude, reported to the owner in summary

| Decision | Reason |
|---|---|
| The daemon is Rust, with a small Python worker for Keeper only. | Commander has no Rust SDK. Other backends then need no Python, and the cache stays out of Python. |
| Keeper login runs in the user's terminal, then the worker detaches. | Commander may ask for a password, 2FA, or device approval. |
| One exit code per error, 80 to 88. `kred run` uses `exec`. | A command's own exit status must not be confused with a `kred` error. |
| Manifests accept canonical URIs only. | Adding a folder must not change what a committed URI means. |
| Manifest grants are read-only. `--vault` grants allow writes. | Least access. |
| The memory backend comes first, inside the daemon. | The daemon and CLI can be tested without a Keeper login. |

## Rejected

| Option | Reason |
|---|---|
| Keeper Secrets Manager | Not available on a personal plan. |
| Commander Service Mode | It exposes the vault through a local REST API. |
| `kred+backend://` URIs, or a default backend | Replaced by vault mapping. |
| Default mask or variable mapping hidden from the user | Implied behavior. |
| Banning `/` in vault names | Suggested in review. The owner kept it. |

## Made by the owner after the spec review

| Decision | Reason |
|---|---|
| Support only Keeper's current typed records. | Only new or upgraded records matter. |

## Made by Claude after the spec review, for the owner to confirm in the pull request

| Decision | Reason |
|---|---|
| A Keeper label that is a valid field name is used unchanged. Others are converted. | Otherwise `API_KEY` reads back as `api_key`, and payloads don't round-trip. |
| Each path has one canonical URI, and a URI is read as written first. | The grammar and encoding rules disagreed, and a canonical URI could be AMBIGUOUS. |

## Made by the owner for the prototype

| Decision | Reason |
|---|---|
| The next check-in is a CLI that reads and writes `kred` records in Keeper. | It shows whether the project is worth more time. |
| Follow the `sdigest` repo for tooling, layout, and conventions. | Consistency. This gives one crate, a `justfile`, `doc/`, and Rust 1.88. |

## Made by Claude for the prototype

| Decision | Reason |
|---|---|
| Defer manifests (`allow`, `run`, `env`; since added), the audit log, the memory backend, `status`, `config check`, delete, and macOS. | The prototype doesn't need them. |
| Commander gets no config file, only a keychain entry named `kred`. This replaces the config path in section 7.2. | With no file, Commander can't fall back to writing credentials in plain text (finding S8). |
| `kred` never turns on Keeper's persistent login. If it is already on, `kred` registers its own device for it. | The setting appears to be account-wide. |
| The daemon keeps no cache of its own. The worker syncs every 5 minutes, and before and after each write. | Commander already holds the vault in memory. |
| `create` makes the vault's root folder if it is missing. Reading from a missing root is NOT_FOUND. | The first `create` then needs no setup in Keeper. |
| New custom fields have Keeper's type `secret`. | Keeper's apps then mask them. |
| Fields that refer to other records, such as `fileRef`, can be read but not written. | A write would also need a matching link in Keeper. |
| Grants use a clock that counts time asleep. | Otherwise a grant outlives a night's sleep (finding S4). |
| A missing host config is read as an empty one. | The UNMAPPED_VAULT error then shows what to add. |

## Made by Claude for `run` and `env`

| Decision | Reason |
|---|---|
| The direnv code goes in `.envrc`, and ends with `exit 1` on failure. | direnv doesn't check sourced files (finding S1), and `return 1` hides the failure (E7). Tested with direnv 2.32.1. |
| Manifest grants keep the 15-minute idle limit. Use `--idle 8h` with direnv, and `direnv reload` after unlocking. | No longer access by default (E1). |
| `kred auth` also fetches changes from Keeper. There is no `kred sync`. | One command fewer (E2). |
| `[expand]` keeps its format, and `allow` shows it as "every field". | Listing fields would change the file format (S6). |
| A field in `[expand]` that can't be read is an error, not a warning. | A missing variable should be noticed. |
| An approval covers the file's path and content, not the host config. | Only the user can change the host config (S6). |
| The rejected variable names gain `RUBYLIB`, `NODE_PATH`, and `JAVA_TOOL_OPTIONS`, but not `GIT_*` or proxy settings. | Some of the others can hold credentials (S12). |

## Made by Claude for `status` and the audit log

| Decision | Reason |
|---|---|
| There is no `debug.jsonl`. | The audit log already has each request's timing and error code. |
| `kred auth` works without a terminal if Keeper needs no password, and doesn't confirm `--vault`. | Any process running as the user can imitate a terminal, so a check would add only friction (S9). |
| `kred auth --vault` still allows writing. | It is the only way to unlock a vault for writing (S10). |
| Errors stay JSON on a terminal. There is no `get --out` or `config init`. | Not needed yet (E4, E6, E8). |
| `run` and `env` report the first failing variable. | Simpler (E5). |
| Old logs are moved aside at 10 MB or 30 days, and removed 60 days after that. | No entry is kept for more than 90 days. |

## Made by Claude for the daemon

| Decision | Reason |
|---|---|
| The first release supports only Linux. | The owner uses Linux. macOS needs another socket path and clock, and a test of the login. |
| The Keeper worker keeps every vault's values in memory while any vault is unlocked. | It has one copy of the whole Keeper account. The daemon still refuses requests for a locked vault (S4). |
| `kred auth` syncs, and there is no separate `sync` operation in the protocol. | Nothing else needs it (T8). |
| Tests don't have a backend that injects errors. | The stand-in for Keeper's server already covers its failures (T8). |

## Made by Claude for daily use of Keeper

| Decision | Reason |
|---|---|
| Records in a nested root belong only to the inner vault. | Otherwise unlocking an outer vault also unlocks production (S2). |
| A record that is also in a folder outside the vault can't be changed. | The change would reach beyond the vault (S3). |
| An update that conflicts with another change fails, without a retry. | The user should see what changed (T12). |

## Made by Claude for delete and purge

| Decision | Reason |
|---|---|
| Keep `_trash/` instead of using Keeper's own trash. | It works the same in every backend, and doesn't depend on Keeper behavior that hasn't been tested (T13). |
| `delete` is refused if it would change who a record is shared with. | Moving it out of a shared folder would take it away from others without saying so (T13). |
| `purge` is refused unless you own the record, and its result is checked. | It deletes the record for everyone, and Commander reports a refusal as a success (T13). |
| The daemon gives a single-use token for each purge, and purges only the record it was given for. | The question to the person can't be skipped by accident, or answered for another record (S10). A program running as the user can still ask for a token. |
| `ls` lists the trash. | Otherwise nothing shows what can be purged. |

## Made by Claude for the first release

| Decision | Reason |
|---|---|
| `just install` copies the Keeper worker out of the checkout, and the build tool is pinned. | Otherwise any change in the checkout, such as switching branches, changes the code that handles credentials (S11). |
| There is no `user` or `server` setting for Keeper. | Keeper's keychain entry keeps the email after the first login, and Commander follows Keeper's redirect to another region (T5). |
| `kred` doesn't offer to turn on persistent login, and has no lock around login. | The setting belongs to the owner's account. A login is reused while its worker runs, so two at once are rare (T5). |

## Made by Claude for publishing

| Decision | Reason |
|---|---|
| The PyPI package holds both the binary and the Keeper worker. | One install gives a matching pair. A separate worker package could be at another version. |
| Without a setting, `kred` runs the `python` in its own directory, and looks nowhere else. | `PATH` could name any Python, and the worker holds the whole vault. |
| The PyPI package pins `keepercommander`, but not its dependencies. | Pinning all of them in a published wheel would hold back their security fixes until the next `kred` release. The cost is that an install from PyPI gets versions that weren't tested. |

## Made by the owner for publishing

| Decision | Reason |
|---|---|
| The minimum Python is 3.13. | On Python 3.10, Keeper Commander's dependencies resolve to a Pillow version with known vulnerabilities. |
