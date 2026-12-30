# Open findings

Findings from the spec review of 2026-12-30 that are not settled. Nothing here is decided. Each entry gives a problem and a recommendation. Settle a milestone's entries before starting it, then delete them and record the outcome in `mvp-spec.md` or `DECISIONS.md`.

**Blocker** marks a finding that should not be deferred past its milestone. IDs match the review. T is technical design, E is ergonomics, and S is security. T1 and T3 were fixed in spec v0.8. The owner dropped T2.

**Basis:** three reviews by Claude agents, using the spec and the Commander 18.2.2 source. No Keeper login was attempted, so server behavior is unconfirmed.

## M0: add to the spike

- **T5, blocker for M4.** Passwordless login is never set up. A new config path is a new Keeper device. It needs persistent login turned on, which looks account-wide, and a data key registered. Test a first login from an empty config, a resume after the process exits, two logins in a row, and a resume after sleep.
- **T13.** Test whether Keeper's own trash can replace `_trash/`. Commander has `trash list` and `trash restore`.
- **T12.** Record what the server returns for an out-of-date revision.

## M2: daemon

- **S4.** Commander's cache keeps a vault's values for as long as the worker runs, even if that vault's own grant has expired. Decide whether that is acceptable. (Expiry itself now counts time asleep.)
- **S5.** The socket path depends on `XDG_RUNTIME_DIR`, so two daemons can run and `kred lock` stops only one. Keep the single-instance lock at one fixed path that records the process ID and socket.
- **T7.** A new daemon has no grants, so by the spec it exits at once. Exit after 10 seconds with no grants and no connections. Re-read the config at each grant, and drop grants for vaults that changed.
- **T8.** The commands, protocol, and trait don't match. Add `sync` to both the protocol and the trait. Build every protocol operation for the memory backend in M2, with a test backend that injects errors. Answer a multi-variable request from one snapshot.
- **Question.** Must the first release support macOS, Linux, or both? macOS needs its own socket path and clock, and a test of the login handoff.

## M4: Keeper, read-only

- **T5, blocker.** Add `[backends.keeper] user` and an optional `server`. Reuse a live worker, and hold a lock during login.
  - **Question:** if persistent login is off, may `kred` offer to turn it on? Recommended, with an explanation and a confirmation, because it affects the owner's other devices.
- **S2, blocker.** Overlapping roots defeat the boundary between environments. In the section 3.1 example, unlocking `personal` also unlocks `MyCo/prd`.
  - **Question:** should a nested vault be reachable only through the inner vault? Recommended.
- **S3.** One Keeper record can be linked into several folders, and folder names needn't be unique. Require `root` to match exactly one folder. Refuse writes to a record that is also linked outside the vault.
- **S11.** `uv sync` installs the worker as editable, so it runs from the git checkout. Use `--no-editable --no-dev` outside any checkout, and pin the build tool.
- **T9.** A blocked worker can outlive `kred lock` by minutes. Add a watchdog thread, fail on throttling, and set deadlines.
- **T10.** The terminal handoff works on Linux if the worker starts in `kred auth`'s process group, then calls `setsid()` and redirects its standard streams. Specify this, and the use of `SCM_RIGHTS`.

## M5: create and update

- **T11.** Commander's `update_record` rebuilds the record and can drop other data. Patch the decrypted record JSON directly.
- **T12.** Conflict detection uses a cached revision. Sync before each update, change only the named fields, and retry once.

## M6: delete and purge

- **T13.** Moving a record to `_trash/` can change who it is shared with. Commander reports a purge as successful even if Keeper refused it, and a purge affects everyone the record is shared with. Check the result, require ownership, and warn.
- **S10.** The purge confirmation exists only in the CLI. Have the daemon require a single-use token.
