# 0000: Record design decisions as short ADRs

## Decision

We record enduring decisions about this project as short Architecture Decision Records (ADRs) in `doc/adrs/`. Each ADR is one Markdown file of about one page. It states the decision first and the reasons after it.

## In practice

- **One decision per ADR.**
- **Frame each ADR around a question or need,** such as "How should we name branches?", not around a single proposal. Record the answers we didn't choose under Options considered.
- **Enduring decisions only.** Write an ADR for a decision that should still hold in a year: an architecture or data design, a tool choice, a convention, or a process. Don't write one for a temporary condition or a one-time cleanup; use an issue for those.
- **Choices made while carrying out the spec stay in `spec/DECISIONS.md`,** one row each. Write an ADR when a decision reaches beyond the spec or needs its options explained. Existing rows stay where they are.
- **Short and top-down.** Put the decision first, then the reasons. Write for a reader who stops after the first section. Aim for one page. Use plain words and short sentences.
- **Merging is acceptance.** An ADR goes through three stages: a *draft* (unnumbered, on a branch), a *proposal* (numbered, discussed in its pull request), and an *accepted* decision (merged to `main`). ADRs have no status line.
- **ADR pull requests should be focused.** They may include additional files that support or implement the ADR, such as rules in `AGENTS.md` that reference the ADR. ADRs *must not* be commingled with bodies of work that depend on these decisions.
- **Accepted ADRs don't change.** Fix typos and links only. To change a decision, write a new ADR. In the same pull request, add this line under the old ADR's title: `Superseded by [NNNN](NNNN-short-title.md).`
- **File name:** `NNNN-short-title.md`, numbered in order: `0001-branch-naming.md`. Name a draft `short-title.md`, and add the next free number when you open its pull request. If two open pull requests use the same number, whoever merges second takes the next free number.
- **Index:** each pull request that adds or supersedes an ADR also updates `doc/adrs/README.md`: one entry per ADR, with its number and linked title, then one or two sentences on when it applies and, if it fits, the main reason. Don't restate the whole argument. Mark superseded ADRs.

## Context

A shared understanding of how a project works is essential for efficient, reliable collaboration. ADRs give people and AI agents one place to propose, discuss, and record decisions. Without such records, code grows without a coherent design, people repeat old debates, and the system becomes hard to maintain. ADRs also record the assumptions behind each decision, so we can tell when an assumption no longer holds and the decision needs another look.

## Assumptions

- Decisions worth recording are infrequent, a few a year, so sequential numbers and one index are enough.
- Contributors and their AI assistants read documents in the repository.
- By the time an ADR reaches a pull request, it has been discussed enough that it is rarely rejected. The closed pull request and its issue are enough of a record for a rejection.

## Consequences

- New contributors and AI assistants can read `doc/adrs/README.md` to learn the project's conventions and the reasons for them.
- Each enduring decision costs a short document and a pull request review, and each new ADR needs a line in the index.
- Once accepted, a decision changes only through a new ADR, which makes changes deliberate and keeps the history of each decision intact.

## Options considered

- **MADR** (Markdown Any Decision Records). More complete, with more sections. We chose this shorter format, based on Michael Nygard's original ADRs, because short records are more likely to be written and read.
- **No ADRs.** Decisions stay in issues, pull requests, and conversations, where they are hard to find and their reasons are lost.

## Template

```markdown
# NNNN: Decision stated as a short sentence

## Decision

What we decided, in a sentence or two.

## In practice

How to put the decision into practice, including how existing code, data, and documents come into line. For example: reformat a file only when a change touches it for another reason.

## Context

The problem or observation that made a decision necessary.

## Assumptions (optional)

What we take to be true that, if it changes, would reopen the decision.

## Consequences

What changes as a result, including costs and trade-offs.

## Options considered

The alternatives, and why we didn't choose each one.
```
