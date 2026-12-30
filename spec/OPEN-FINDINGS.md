# Open findings

Findings from the spec review of 2026-12-30 that are not settled. Nothing here is decided. Each entry gives a problem and a recommendation. Settle a milestone's entries before starting it, then delete them and record the outcome in `mvp-spec.md` or `DECISIONS.md`.

**Blocker** marks a finding that should not be deferred past its milestone. IDs match the review. T is technical design, E is ergonomics, and S is security. T1 to T3 were fixed in spec v0.8.

**Basis:** three reviews by Claude agents, using the spec and the Commander 18.2.2 source. No Keeper login was attempted, so server behavior is unconfirmed.

## M0: add to the spike

- **T5, blocker for M4.** Passwordless login is never set up. A new config path is a new Keeper device. It needs persistent login turned on, which looks account-wide, and a data key registered. Test a first login from an empty config, a resume after the process exits, two logins in a row, and a resume after sleep.
- **S8.** Test Commander with an empty `config_filename` and `config_storage` preset to the keychain, so it has no file to fall back to.
- **T13.** Test whether Keeper's own trash can replace `_trash/`. Commander has `trash list` and `trash restore`.
- **T12.** Record what the server returns for an out-of-date revision.

## M2: daemon

- **T4, blocker.** The spec doesn't say what a manifest grant is tied to. Tie it to the manifest path, hash, and set of URIs. A new grant for a path replaces the old one, and `allow` or `deny` drops it. When grants overlap, use the narrowest, and reset only its idle timer.
- **S4.** Rust's `Instant` doesn't count time asleep, so a 15-minute grant can survive a night. Use a clock that counts sleep (`CLOCK_BOOTTIME` on Linux), and check expiry on every request. Erase cached values that no remaining grant covers.
- **S5.** The socket path depends on `XDG_RUNTIME_DIR`, so two daemons can run and `cred lock` stops only one. Keep the single-instance lock at one fixed path that records the process ID and socket.
- **T6.** `cred lock` is itself versioned, so it can't fix a version mismatch. Freeze the message format of `lock` and `status`.
- **T7.** A new daemon has no grants, so by the spec it exits at once. Exit after 10 seconds with no grants and no connections. Re-read the config at each grant, and drop grants for vaults that changed.
- **T8.** The commands, protocol, and trait don't match. Add `sync` to both the protocol and the trait. Build every protocol operation for the memory backend in M2, with a test backend that injects errors. Answer a multi-variable request from one snapshot.
- **Question.** Must the first release support macOS, Linux, or both? macOS needs its own socket path and clock, and a test of the login handoff.

## M3: CLI

- **S1, blocker.** direnv approves only `.envrc`, not the `.envrc.cred` it sources. A later `git pull` can change that file and run code without approval. Put the snippet in `.envrc` itself. Reproduced with direnv 2.37.1.
- **E1, blocker.** With direnv, the 15-minute idle limit expires during normal work, and shells that failed don't recover after `cred auth`.
  - **Question:** drop the idle limit for manifest grants, keeping them read-only with an 8-hour maximum? Recommended, though it lengthens the time any process running as the user can read those records.
  - Touch a stamp file at each grant, and watch it from `.envrc`, so failed shells recover.
- **E2, blocker.** After a rotation, `direnv reload` can load the old value for up to 5 minutes. Add `cred sync`, make `cred auth` sync, and show the last refresh in `cred status`.
- **E3, blocker.** `cred auth` has no `--manifest`, so the setup in section 15.1 can't be authorized. Add it, and make each error hint a command that would fix that request.
- **S6.** `cred allow` shows less than it approves. Make `[expand]` list its fields. Show each vault's backend and root, and require approval again if they change. Mark `~uid` entries as unverified. Escape all displayed text. M1 parses the current `[expand]` format, so this changes that parser.
- **`[expand]` contradiction.** Section 4.1 omits unreadable fields from a whole record, but section 5 makes a value that isn't a single string an error. S6 would settle this.
- **S7.** `sh` quoting is unsafe in fish, where a value containing a backslash and a quote can run as code. Define and test quoting for each shell.
- **S9.** Expiry doesn't protect an unlocked, unattended computer, because `cred auth` can resume without a password. Require a terminal for `cred auth`, and confirm `--vault`. Say in section 11.1 that a process running as the user may also copy the Keeper device credentials.
- **S10. Question:** make `cred auth --vault` read-only unless `--write` is given? Recommended. It would reverse a decision made by Claude.
- **S12.** Add to the rejected variable names: `GIT_*`, `JAVA_TOOL_OPTIONS`, `NODE_PATH`, `RUBYLIB`, `HTTPS_PROXY` and similar, `SSL_CERT_FILE` and similar, `HOME`, and `XDG_*`. Say that the list is incomplete and that approval is the real control. M1 implements the current list.
- **E4.** Print errors as text when stderr is a terminal, and as JSON otherwise. Give the reason for AUTH_REQUIRED.
- **E5.** Report every failing manifest entry at once. Have `cred allow` mark unmapped vaults.
- **E6.** Tools such as `kubectl` and `ssh -i` need files. Add `cred get --out FILE`, with mode 0600 and an atomic write. State whether field output ends in a newline.
- **E7.** direnv reports success even when `cred env` fails, and `direnv exec` then runs the command without the variables. Document this, and test under real direnv.
- **E8.** Accept a config file that others can read but not write. Add `cred config init`. Have `cred ls --uri` print field URIs.

## M4: Keeper, read-only

- **T5, blocker.** Add `[backends.keeper] user` and an optional `server`. Reuse a live worker, and hold a lock during login.
  - **Question:** if persistent login is off, may `cred` offer to turn it on? Recommended, with an explanation and a confirmation, because it affects the owner's other devices.
- **S2, blocker.** Overlapping roots defeat the boundary between environments. In the section 3.1 example, unlocking `personal` also unlocks `MyCo/prd`.
  - **Question:** should a nested vault be reachable only through the inner vault? Recommended.
- **S3.** One Keeper record can be linked into several folders, and folder names needn't be unique. Require `root` to match exactly one folder. Refuse writes to a record that is also linked outside the vault.
- **S8.** The check for plain-text credentials misses later logins, and deleting the file doesn't revoke them. Prevent the file if the M0 test succeeds. Check again after each resume.
- **S11.** `uv sync` installs the worker as editable, so it runs from the git checkout. Use `--no-editable --no-dev` outside any checkout, and pin the build tool.
- **S13.** Repeat the canary test with the Python worker, in M4, M5, and M7. Audit `allow` and `deny`.
- **T9.** A blocked worker can outlive `cred lock` by minutes. Add a watchdog thread, fail on throttling, and set deadlines.
- **T10.** The terminal handoff works on Linux if the worker starts in `cred auth`'s process group, then calls `setsid()` and redirects its standard streams. Specify this, and the use of `SCM_RIGHTS`.
- **Question.** Does the owner need SSH keys or attachments from Keeper? Spec v0.8 lists object fields but can't read them. SSH keys could be read as `keyPair.privateKey`.

## M5: create and update

- **T11.** Commander's `update_record` rebuilds the record and can drop other data. Patch the decrypted record JSON directly.
- **T12.** Conflict detection uses a cached revision. Sync before each update, change only the named fields, and retry once.

## M6: delete and purge

- **T13.** Moving a record to `_trash/` can change who it is shared with. Commander reports a purge as successful even if Keeper refused it, and a purge affects everyone the record is shared with. Check the result, require ownership, and warn.
- **S10.** The purge confirmation exists only in the CLI. Have the daemon require a single-use token.
