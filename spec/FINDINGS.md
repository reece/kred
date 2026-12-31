# Findings

Facts about Keeper Commander that bear on M0. Add spike results here.

**Basis:** source inspection of `keepercommander` 18.2.2 on 2026-12-30. No Keeper login was attempted, so server behavior is untested. Paths are relative to `keepercommander/`. Rows marked "checked" were read twice; confirm the others before relying on them.

## From source

| Topic | Finding | Where |
|---|---|---|
| Credential storage | The OS keychain is chosen only if it is available. Otherwise, or if storing fails, credentials are written in plain text to the config file, mode 0600. Checked. | `config_storage/loader.py:215-275` |
| Older installs | If the config file already holds credentials, Commander keeps using the file. Checked. | `config_storage/loader.py`, `load_config_properties` |
| Session resume | A `clone_code` is sent at login, and a new one is stored after each login. Checked. | `loginv3.py:73-80, 374` |
| Logout | Only `logout` calls the server's `vault/logout_v3`. Exiting doesn't. Checked. | `commands/utils.py:2062` |
| Persistent login | Set through a user setting, so it may be account-wide. Checked. | `loginv3.py`, `set_user_setting` |
| Full sync | A full sync clears the live caches in place. No locks were found in `api.py`, `sync_down.py`, or `record_management.py`. Checked. | `sync_down.py:117-130` |
| Working directory | `config.json` in the current directory is used as a fallback. Checked. | `__main__.py:76-79` |
| Blocking prompts | Startup helpers can call `input()`. Build `KeeperParams` directly. Checked. | `__main__.py:52-116` |
| Incremental sync | Uses a continuation token. | `sync_down.py:49, 113-116` |
| Separate state | The keychain entry is keyed by the config path, so a separate path isolates it. | `config_storage/loader.py:43-50` |
| Read | `params.record_cache`, loaded with `KeeperRecord.load`. | `vault.py:108` |
| Create and update | `add_record_to_folder`, `update_record`. Updates send the cached revision. | `record_management.py:26, 222, 320` |
| Move | No library function. `FolderMoveCommand` accepts UIDs. | `commands/folder.py:903-1126` |
| Create folder | `FolderMakeCommand`. `user_folder=True` avoids a prompt. | `commands/folder.py:571` |
| Permanent delete | `api.delete_record`. | `api.py:1336` |
| Folder tree | Nodes have `uid`, `parent_uid`, and `name`. | `subfolder.py` |
| `/` in folder names | Supported by the client, written `//` in its paths. | `subfolder.py:38-52, 183-190` |
| Field types | Built-in fields often have a type but no label. Some values are objects, numbers, or booleans. | `record_types.py:18-61` |
| Session expiry | Commander clears the token and raises an error. | `api.py:899-900, 928-929` |

## From the prototype

Checked by running Commander 18.2.2's own code against a stand-in for Keeper's server (`tests/fake/`), with no real login.

| Topic | Finding |
|---|---|
| Keychain without a file | Login, resume, and storage work with an empty `config_filename`. Checked with a real GNOME keyring. |
| Terminal handoff | A worker that starts in `kred auth`'s process group can call `setsid()`, drop the terminal, and keep serving after the terminal closes. |
| Unknown attributes | Commander's `TypedRecord` drops field attributes it doesn't know, such as `privacyScreen`. `kred` updates the raw JSON instead. |
| Folder names | `mkdir` parses its argument as a path. `kred` sends `folder_add` itself, so `/` and `..` work as names. |

## From the first live login

On 2026-12-30 the owner ran the README's steps with a real Keeper account: `kred auth`, then `create` and `get` in the test folder. All of them worked, and the owner confirmed that the record is in Keeper.

On the same day, the owner also ran these with the real account:

- **G2 holds.** `keeper whoami` was still logged in after `kred auth`, and `kred auth` still resumed after `keeper whoami`.
- `kred auth` resumed with persistent login several times, and asked for no password.
- `kred delete` moved a record to `_trash/`, and made the folders it needed. `kred purge` then deleted it, and Keeper no longer listed it.
- A vault nested in another kept its records to itself.
- `kred update` changed one field, and then a whole record.
- `kred run` gave a command the fields of a record that `kred.toml` names.
- 20 `kred get` calls took 0.09 s in all, once the vault was unlocked.
- `just test-live` passed, 6 of 6 in 9.9 s, right after the laptop had been suspended. It starts a new daemon and runs `kred auth` where no password can be typed, so the saved login still resumed. The length of the suspend wasn't recorded.

It isn't recorded whether 2FA or device approval came up. An expired session, shared folders, and an update to an out-of-date revision haven't been reported on.

## Needs a live login

The questions in `mvp-spec.md` section 13, plus:
- Can a stored `clone_code` be reused by a second process?
- How long do the first sync, an incremental sync, and a write take?

## Seen on the owner's laptop

- `keeper get` takes 10 to 12 seconds per call. Inside `keeper shell`, fetches are nearly instant after a slow start.
- The existing Commander config uses the OS keychain.
