# Open findings

Findings from the spec review of 2026-12-30 that are not settled. Nothing here is decided. Each entry gives a problem and a recommendation. Settle a milestone's entries before starting it, then delete them and record the outcome in `mvp-spec.md` or `DECISIONS.md`.

**Blocker** marks a finding that should not be deferred past its milestone. IDs match the review. T is technical design, E is ergonomics, and S is security. T1 and T3 were fixed in spec v0.8. The owner dropped T2.

**Basis:** three reviews by Claude agents, using the spec and the Commander 18.2.2 source. No Keeper login was attempted, so server behavior is unconfirmed.

## M0: add to the spike

- **T5, blocker for M4.** Passwordless login is never set up. A new config path is a new Keeper device. It needs persistent login turned on, which looks account-wide, and a data key registered. Test a first login from an empty config, a resume after the process exits, two logins in a row, and a resume after sleep.
- **T13.** Test whether Keeper's own trash can replace `_trash/`. Commander has `trash list` and `trash restore`.
- **T12.** Record what the server returns for an out-of-date revision.

## M4: Keeper, read-only

- **T5, blocker.** Add `[backends.keeper] user` and an optional `server`. Reuse a live worker, and hold a lock during login.
  - **Question:** if persistent login is off, may `kred` offer to turn it on? Recommended, with an explanation and a confirmation, because it affects the owner's other devices.
- **S11.** `uv sync` installs the worker as editable, so it runs from the git checkout. Use `--no-editable --no-dev` outside any checkout, and pin the build tool.

## M6: delete and purge

- **T13.** Moving a record to `_trash/` can change who it is shared with. Commander reports a purge as successful even if Keeper refused it, and a purge affects everyone the record is shared with. Check the result, require ownership, and warn.
- **S10.** The purge confirmation exists only in the CLI. Have the daemon require a single-use token.
