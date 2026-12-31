"""One login to the person's real Keeper account, for the whole run.

These tests run only through `just test-live`. They have their own daemon,
config and state, so a `kred` that is in use isn't touched. They reach one
folder, FOLDER, and delete only the records that this run made.
"""

import json
import os
import secrets
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parents[1]))

from kred_cli import KRED, Cli  # noqa: E402

# The test folder in the README, then one that only these tests use. It is the
# same each time, because kred can't delete folders.
FOLDER = ["kred-test", "kred-live-tests"]
WHERE = " > ".join(FOLDER)


class Live(Cli):
    def __init__(self, tmp: Path) -> None:
        runtime, cwd = tmp / "run", tmp / "project"
        runtime.mkdir(mode=0o700)
        cwd.mkdir()
        # The worker of this checkout. The tests of these tests replace it.
        python = os.environ.get("KRED_LIVE_PYTHON", sys.executable)
        root = "/".join(FOLDER)
        config = tmp / "config" / "kred" / "config.toml"
        config.parent.mkdir(parents=True)
        config.write_text(
            f"[backends.keeper]\npython = {json.dumps(python)}\n"
            f'[vaults.live]\nbackend = "keeper"\nroot = "{root}"\n'
            f'[vaults.inner]\nbackend = "keeper"\nroot = "{root}/inner"\n'
        )
        config.chmod(0o600)
        env = {k: os.environ[k] for k in ("PATH", "HOME", "USER", "LANG") if k in os.environ}
        # The keychain is reached over D-Bus, whose usual address depends on
        # the runtime directory that is replaced here.
        bus = f"unix:path={os.environ.get('XDG_RUNTIME_DIR', '')}/bus"
        env |= {
            "TERM": "dumb",
            "DBUS_SESSION_BUS_ADDRESS": os.environ.get("DBUS_SESSION_BUS_ADDRESS", bus),
            "XDG_RUNTIME_DIR": str(runtime),
            "XDG_CONFIG_HOME": str(tmp / "config"),
            "XDG_STATE_HOME": str(tmp / "state"),
        }
        super().__init__(env, cwd, timeout=120)
        self.id = secrets.token_hex(4)
        self.uri = f"kred://live/r-{self.id}"

    def log_in(self) -> None:
        """Resumes the saved login. Without a terminal, nothing can be asked."""
        done = subprocess.run(
            [KRED, "auth", "--vault", "live"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            env=self.env,
            cwd=self.cwd,
            timeout=self.timeout,
            start_new_session=True,
        )
        if done.returncode:
            # Only the last line is kred's. Commander's lines name the account.
            error = (done.stderr.splitlines() or ["no error was given"])[-1]
            pytest.exit(
                f"The live tests can't log in to Keeper: {error}\n"
                "They need a login that resumes without a password. Turn on persistent "
                "login in Keeper, run `kred auth --vault test` once, and try again.",
                returncode=1,
            )

    def records(self) -> list[str]:
        """The URI of every record in the tests' folder."""
        done = self.run("ls", "--uri", "kred://live")
        if done.returncode == 80:  # the folder isn't there before the first run
            return []
        assert done.returncode == 0, done.stderr
        return [line for line in done.stdout.splitlines() if "#" not in line]

    def purge(self, uri: str) -> tuple[int, str]:
        name = uri.rsplit("/", 1)[1]
        return self.terminal("purge", uri, answers={"to confirm:": name + "\n"})

    def clean_up(self) -> None:
        """Purges what this run made, and fails if anything is left."""
        left = [f"a record whose name contains {self.id}, if it was made"]
        try:
            left = [uri for uri in self.records() if self.id in uri]
            left = [uri for uri in left if self.purge(uri)[0] != 0]
        finally:
            if left:
                pytest.fail(
                    f"Could not clean up. Delete this from {WHERE} in Keeper's app: "
                    + ", ".join(left),
                    pytrace=False,
                )


@pytest.fixture(scope="session")
def live(tmp_path_factory):
    if os.environ.get("KRED_LIVE") != "1":
        pytest.skip("these use a real Keeper account; run `just test-live`")
    live = Live(tmp_path_factory.mktemp("live"))
    try:
        live.log_in()
        if old := live.records():
            pytest.exit(
                f"Records from an earlier run are in {WHERE}. "
                "Delete them in Keeper's app first: " + ", ".join(old),
                returncode=1,
            )
        try:
            yield live
        finally:
            live.clean_up()
    finally:
        live.run("lock")


@pytest.fixture(scope="session")
def record(live):
    """The URI of the one record that a run makes."""
    live.ok("create", live.uri, "--from-json", "-", stdin='{"alpha":"beta","foo":"bar"}')
    return live.uri
