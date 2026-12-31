"""A user's machine for end-to-end tests: the built `kred` binary on a
pseudo-terminal, with the real daemon and worker, and a stand-in for Keeper's
server (see tests/fake/)."""

import os
import sys
import time
from pathlib import Path

sys.path[:0] = [str(Path(__file__).parents[1] / name) for name in ("", "fake")]

import fake_keeper  # noqa: E402
from kred_cli import KRED, ROOT, Cli  # noqa: E402

__all__ = ["KRED", "SECRET", "Host", "fake_keeper", "wait_for"]

SECRET = "s3cr=t \"'$x é"


class Host(Cli):
    """A user's home, runtime directory, and Keeper account."""

    def __init__(self, tmp_path: Path) -> None:
        self.dir = tmp_path
        self.runtime = tmp_path / "run"
        self.runtime.mkdir(mode=0o700)
        cwd = tmp_path / "project"
        cwd.mkdir()
        self.keeper = fake_keeper.FakeKeeper(tmp_path / "keeper.json")
        python = tmp_path / "python"
        launcher = ROOT / "tests" / "fake" / "worker.py"
        state = self.keeper.path
        python.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{launcher}" "{state}" "$@"\n')
        python.chmod(0o755)
        self.config = tmp_path / "config" / "kred" / "config.toml"
        self.config.parent.mkdir(parents=True)
        self.config.write_text(
            f'[backends.keeper]\npython = "{python}"\n'
            '[vaults.test]\nbackend = "keeper"\nroot = "kred-test"\n'
            '[vaults."My/all"]\nbackend = "keeper"\nroot = ""\n'
        )
        self.config.chmod(0o600)
        env = {
            "PATH": os.environ["PATH"],
            "HOME": str(tmp_path),
            "TERM": "dumb",
            "XDG_CONFIG_HOME": str(tmp_path / "config"),
            "XDG_RUNTIME_DIR": str(self.runtime),
        }
        super().__init__(env, cwd)

    def auth(self, *args: str) -> str:
        answers = {"email": fake_keeper.EMAIL + "\n", "Password:": fake_keeper.PASSWORD + "\n"}
        status, seen = self.terminal("auth", *(args or ("--vault", "test")), answers=answers)
        assert status == 0, seen
        assert fake_keeper.PASSWORD not in seen
        return seen

    def processes(self) -> list[int]:
        """This host's daemon and worker, found by their runtime directory or state file."""
        found = []
        for proc in Path("/proc").iterdir():
            if proc.name.isdigit() and int(proc.name) != os.getpid():
                try:
                    command = (proc / "cmdline").read_bytes().decode()
                except OSError:
                    continue
                if str(self.keeper.path) in command:
                    found.append(int(proc.name))
        return found


def wait_for(condition) -> None:
    deadline = time.monotonic() + 15
    while not condition():
        assert time.monotonic() < deadline, "timed out"
        time.sleep(0.05)
