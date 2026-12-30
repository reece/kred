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
| Plain `cred auth` unlocks only what `cred.toml` needs. | Least access. |
| Manifests need approval with `cred allow`. | Same model as direnv. |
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
| One exit code per error, 80 to 88. `cred run` uses `exec`. | A command's own exit status must not be confused with a `cred` error. |
| Manifests accept canonical URIs only. | Adding a folder must not change what a committed URI means. |
| Manifest grants are read-only. `--vault` grants allow writes. | Least access. |
| The memory backend comes first, inside the daemon. | The daemon and CLI can be tested without a Keeper login. |

## Rejected

| Option | Reason |
|---|---|
| Keeper Secrets Manager | Not available on a personal plan. |
| Commander Service Mode | It exposes the vault through a local REST API. |
| `cred+backend://` URIs, or a default backend | Replaced by vault mapping. |
| Default mask or variable mapping hidden from the user | Implied behavior. |
| Banning `/` in vault names | Suggested in review. The owner kept it. |

## Made by Claude after the spec review, for the owner to confirm in the pull request

| Decision | Reason |
|---|---|
| A Keeper label that is a valid field name is used unchanged. Others are converted. | Otherwise `API_KEY` reads back as `api_key`, and payloads don't round-trip. |
| Legacy (version 2) Keeper records are readable but not writable. Record notes map to `notes`. | Without a mapping, their contents are silently missing. |
| 2FA seeds and record references are listed but can't be read. | They are strings, so they would otherwise be exported like passwords. Reading can be added later. |
| Each path has one canonical URI, and a URI is read as written first. | The grammar and encoding rules disagreed, and a canonical URI could be AMBIGUOUS. |
| Names are compared exactly, with no Unicode normalization. | Least behavior. |
