# 0001: Name branches `<user>/<type>/[<issue>-]<short-name>`

## Decision

Every new branch name states who owns the branch, what kind of change it is, which issue, if any, motivated it, and what it is about: `<user>/<type>/[<issue>-]<short-name>`. For example, `reece/feat/7-status-and-config-check`.

## In practice

- **user:** the GitHub username of the person responsible for the branch, even when an AI assistant writes the code. An agent working without a person directing it uses its own name.
- **type:** one of the [Conventional Commits](https://www.conventionalcommits.org/) types: `feat`, `fix`, `docs`, `test`, `refactor`, `perf`, `build`, `ci`, or `chore`.
- **issue:** the number of the issue that explains why the work is needed. Most work should start with an issue. Leave the number out only for trivial changes, such as a typo.
- **short-name:** two to five lowercase words joined by hyphens.
- Branches that existed before this ADR keep their names.
- The pull request description says `Closes #<issue>`, so the issue closes when the change reaches `main`.
- `gh issue develop <issue> --name <branch> --checkout` creates the branch, links it to the issue, and switches to it.

## Context

How should we name branches in this repo? Standardized branch name syntax helps humans and agents quickly associate work with people and intentions. A convention is particularly valuable when there are multiple environments, bugs, features, and contributors in flight concurrently. And a convention costs very little to adopt when using AI agents.

## Assumptions

- Contributors push branches to one shared repository, not to personal forks.
- Pull requests are merged with merge commits, so branch names appear in history.
- No CI or branch-protection rule matches on branch names.
- We may adopt Conventional Commits for commit messages or pull request titles later.

## Consequences

- Anyone can tell who owns a branch, and so who may rebase or delete it. To list one person's branches: `git branch -r --list 'origin/reece/*'`.
- Each branch links to the issue that motivated it, before and after its pull request exists.
- Declaring a type at the start states the intent of the work. If a change no longer fits the type, it probably belongs on a separate branch.
- Branch types use the Conventional Commits vocabulary, so adopting Conventional Commits later needs no second set of words.
- Branch names are longer, and nobody can create a branch named just `<user>`.

## Options considered

- **Type first, as in Conventional Branch or Git Flow** (`feat/7-...`). These have no place for the owner. Type-first ordering is most useful when CI or branch protection matches branch types, such as `release/*`, and we have no such rules.
- **No type, as in Linear's default** (`reece/7-...`). This is shorter, and the issue already carries its kind. We kept the type because it states the intent and scope of the work up front, and it matches the Conventional Commits vocabulary.
- **No user.** That works when each person pushes to their own fork, but we share one repository.
- **Issue number only** (`reece/feat/7`). This is unique, but people can't recognize a branch from a number in branch lists or in history.
- **No rule.** Assistant sessions then pick names such as `claude/project-thread-j3tj3g`, which say nothing about the work.
