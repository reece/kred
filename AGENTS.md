# Instructions for AI assistants working on kred

Read this before writing code or giving commands. The person you are helping may run your commands exactly as written: give complete commands, say which folder to run them in, and say what output to expect.

[spec/mvp-spec.md](spec/mvp-spec.md) says what to build. Read the sections your issue names, and [spec/DECISIONS.md](spec/DECISIONS.md) for the reasons. Read the ADRs in [doc/adrs/](doc/adrs/README.md) for how the project works.

Documentation describes the system as it is now. Don't compare it with an earlier version or say what changed; that belongs in ADRs, `spec/DECISIONS.md`, issues and pull requests.

**Name only files that exist in the same commit.** This applies to links and plain paths, in docs and in code comments. Don't point to a file on another branch. Links to issues, pull requests and outside websites are fine. The spec is exempt, because it describes files that are still to be written.

## Scope and questions

- Build only what the issue and the spec ask for. Don't add features, and don't raise ideas nobody asked about.
- Tie every investigation and question to the objective the person last gave (usually an issue). Ask only when the answer would change what gets built, what ships or the risk; if the spec, an ADR, the code or an issue settles it, don't ask. Ask one substantive question at a time. Never decide in the person's place.
- Before starting a milestone, settle its entries in [spec/OPEN-FINDINGS.md](spec/OPEN-FINDINGS.md) as the spec's section 14 describes.

## Running things

- Use `just` recipes (`just` lists them). Python runs through uv (`uv run`, `uv add --project keeper-worker <pkg>`). Don't use `pip`.
- Join a sequence of commands with `&&`, so a failed step stops the rest.
- kred doesn't support Windows; don't add Windows code paths or PowerShell instructions.

## Secrets

- Never put a secret value in a command line, log, error message, temporary file, issue or pull request. The spec's section 11 has the full requirements.
- Use synthetic values in tests, fixtures and examples. Never commit `.env` files or credentials.
- Only the person logs in to Keeper. Never ask for their credentials. Limit live checks to the test folder in the README.

## Failures

- Never let a failure that affects data or access pass silently. Stop with an error that says what is wrong and, where there is one, gives the command that fixes it. Don't fall back to an old value, a default or a partial result.
- Write files so a reader never sees half of one: write to a temporary name, then rename it into place.

## Changes and tests

- Every change to behavior comes with a test or an update to one: Rust unit tests beside the code, pytest in `keeper-worker/tests/` for the worker, and pytest in `tests/e2e/` for the whole command line. Before committing, run `just cqa` and `just test`, and confirm they pass.
- Tests use the stand-in in `tests/fake/`, and never connect to Keeper. The exception is `tests/live/`: run `just test-live` only when the person asks for it, never add it to CI, and keep it to one login, one record and its own folder. Say in the pull request what still needs a live check.
- Keep changes small and focused (under about 400 changed lines where you can). Don't reformat, rename or move files unless that is the task.
- Open text files with explicit UTF-8. Use LF line endings. In new Markdown files, write each paragraph and list item as one line.

## Issues

- Work is planned in GitHub issues: an epic, a sub-issue for each milestone, and sub-issues of those where a milestone needs several pull requests. The [MVP epic](https://github.com/reece/kred/issues/3) covers the spec.
- When you file an issue that belongs to an epic, attach it as a sub-issue in the same step and give it the epic's scope label, such as `mvp`. "Part of #N" in the text does not attach it. `gh api -X POST repos/reece/kred/issues/<parent>/sub_issues -F sub_issue_id=$(gh api repos/reece/kred/issues/<issue> --jq .id)`
- Before you call an epic or milestone done, compare its **Delivers** text with the code on `main`. File and attach an issue for anything missing, then report the sub-issue count.

## Git

- Start from an issue. Name the branch `<user>/<type>/[<issue>-]<short-name>` ([ADR 0001](doc/adrs/0001-branch-naming.md)); `<user>` is the GitHub username of the person you are helping. Write `Closes #<issue>` in the pull request, or `No issue: <reason>` for a trivial change.
- **Stack dependent work.** If a change needs another that isn't merged yet, start its branch from that branch, target the pull request at it, and say which pull request to merge first. Otherwise start from `main`. There are no epic branches.
- Merge a stack from the bottom up, with merge commits. Before merging a pull request, check that it targets `main`: GitHub retargets it when the branch below is deleted. GitHub acts on `Closes` only when the change reaches `main`, so check after each merge that the issue closed.
- To get later changes from the branch below, merge that branch into yours, never the reverse.
- **Only Reece merges into `main`.** Never push to `main`. Ask before pushing or opening pull requests unless the person has said otherwise.
- A pull request's draft state says whether more work is expected on its branch. Keep it in draft while you or anyone else expects to change it, and mark it ready (`gh pr ready <n>`) when no more work is expected. Don't wait for CI; the person follows that. If more work comes up, return it to draft (`gh pr ready <n> --undo`).
- Several assistant sessions may work on this repository. Never merge into, reset, tag or push a branch another session is working on without the person's say-so. Never force-push or delete branches or worktrees.
- Commit small steps with messages that say what changed and why. If a hook fails, fix the problem; don't skip the hook.
