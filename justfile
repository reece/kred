# Developer and CI tasks for kred. CI runs these same recipes, so a recipe
# that passes locally passes in CI. Run `just` to list them.

# List recipes
default:
    @{{ just_executable() }} --list

# Install the kred command, and the Keeper worker in keeper-worker/.venv
[group('setup')]
install:
    cargo install --locked --path .
    uv sync --locked --no-dev --project keeper-worker

# Create both .venvs and install the git hooks
[group('setup')]
devready:
    uv sync --locked --project keeper-worker
    uv sync --locked
    uv run prek install -f

# Check lockfiles, lint, formatting (all files; narrow with e.g. --from-ref origin/main)
[group('quality')]
cqa *args="--all-files":
    cargo metadata --locked --format-version 1 > /dev/null
    uv lock --locked
    uv lock --locked --project keeper-worker
    uv run --only-group lint prek run {{ args }}

# Run all tests
[group('test')]
test: test-rust test-worker test-e2e

# Rust unit tests
[group('test')]
test-rust:
    cargo test --locked

# Keeper worker tests, against a stand-in for Keeper's server
[group('test')]
test-worker:
    cd keeper-worker && uv run --locked pytest

# The whole command line, against the same stand-in
[group('test')]
test-e2e:
    cargo build --locked
    uv run --locked --project keeper-worker pytest tests/e2e

# Tests against your real Keeper account. They change only the folder kred-test > kred-live-tests
[group('live')]
test-live:
    cargo build --locked
    KRED_LIVE=1 uv run --locked --project keeper-worker pytest -x -v tests/live

# Check packaging of the crate
[group('build')]
build:
    cargo package --locked --allow-dirty

# Remove build outputs and caches (keeps the .venvs)
[group('cleanup')]
clean:
    cargo clean
    rm -rf .pytest_cache .ruff_cache keeper-worker/.pytest_cache
    find . -name .venv -prune -o -name __pycache__ -type d -exec rm -rf {} +
