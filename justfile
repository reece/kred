# Developer and CI tasks for kred. CI runs these same recipes, so a recipe
# that passes locally passes in CI. Run `just` to list them.

# List recipes
default:
    @{{ just_executable() }} --list

# Install the kred command, and the Keeper worker in ~/.local/share/kred/keeper-worker
[group('setup')]
install:
    cargo install --locked --path .
    # Without --reinstall-package, uv keeps an old copy when only the code has changed.
    UV_PROJECT_ENVIRONMENT="{{ data_directory() }}/kred/keeper-worker/.venv" uv sync --locked --no-dev --no-editable --reinstall-package kred-keeper-worker --project keeper-worker

# Create both .venvs and install the git hooks
[group('setup')]
devready:
    uv sync --locked --project keeper-worker
    uv sync --locked --only-group lint
    uv run --only-group lint prek install -f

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

# The same tests, with the wheel from `just build` in a clean environment
[group('test')]
test-wheel:
    rm -rf target/wheel-test
    uv venv target/wheel-test
    uv pip install --python target/wheel-test dist/*.whl pytest
    KRED_BIN="$PWD/target/wheel-test/bin/kred" target/wheel-test/bin/python -m pytest tests/e2e

# Tests against your real Keeper account. They change only the folder kred-test > kred-live-tests
[group('live')]
test-live:
    cargo build --locked
    KRED_LIVE=1 uv run --locked --project keeper-worker pytest -x -v tests/live

# Check packaging: the crate, plus an sdist and a wheel for this platform in dist/
[group('build')]
build:
    rm -rf dist
    cargo package --locked --allow-dirty
    uv build

# Remove build outputs and caches (keeps the .venvs)
[group('cleanup')]
clean:
    cargo clean
    rm -rf dist .pytest_cache .ruff_cache keeper-worker/.pytest_cache
    find . -name .venv -prune -o -name __pycache__ -type d -exec rm -rf {} +
