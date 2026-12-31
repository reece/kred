# Open findings

Findings from the spec review of 2026-12-30 that are not settled. Nothing here is decided. Each entry gives a problem and a recommendation. Settle a milestone's entries before starting it, then delete them and record the outcome in `mvp-spec.md` or `DECISIONS.md`.

**Blocker** marks a finding that should not be deferred past its milestone. IDs match the review. T is technical design, E is ergonomics, and S is security. T1 and T3 were fixed in spec v0.8. The owner dropped T2.

**Basis:** three reviews by Claude agents, using the spec and the Commander 18.2.2 source. No Keeper login was attempted, so server behavior is unconfirmed.

## M0: add to the spike

- **T5.** Test a first login from an empty config with persistent login off, and a resume after sleep.
- **T12.** Record what the server returns for an out-of-date revision.
