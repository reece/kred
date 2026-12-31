"""A user's machine for end-to-end tests: the built `kred` binary on a
pseudo-terminal, with the real daemon and worker, and a stand-in for Keeper's
server (see tests/fake/)."""

import json
import os
import pty
import select
import signal
import subprocess
import sys
import termios
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[2]
sys.path.insert(0, str(ROOT / "tests" / "fake"))

import fake_keeper  # noqa: E402

KRED = ROOT / "target" / "debug" / "kred"
# Prompts whose answers are shown.
ECHOED = {"email", "[y/N]", "to confirm:"}
SECRET = "s3cr=t \"'$x é"


class Host:
    """A user's home, runtime directory, and Keeper account."""

    def __init__(self, tmp_path: Path) -> None:
        self.dir = tmp_path
        self.runtime = tmp_path / "run"
        self.runtime.mkdir(mode=0o700)
        self.cwd = tmp_path / "project"
        self.cwd.mkdir()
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
            '[vaults.test]\nbackend = "keeper"\nroot = "cred-test"\n'
            '[vaults."My/all"]\nbackend = "keeper"\nroot = ""\n'
        )
        self.config.chmod(0o600)
        self.env = {
            "PATH": os.environ["PATH"],
            "HOME": str(tmp_path),
            "TERM": "dumb",
            "XDG_CONFIG_HOME": str(tmp_path / "config"),
            "XDG_RUNTIME_DIR": str(self.runtime),
        }

    def run(self, *args: str, stdin: str = "") -> subprocess.CompletedProcess:
        return self.command(KRED, *args, stdin=stdin)

    def command(self, *args: str | Path, stdin: str = "") -> subprocess.CompletedProcess:
        """Runs any program in the working directory."""
        return subprocess.run(
            args,
            input=stdin,
            capture_output=True,
            text=True,
            env=self.env,
            cwd=self.cwd,
            timeout=30,
        )

    def ok(self, *args: str, stdin: str = "") -> str:
        done = self.run(*args, stdin=stdin)
        assert done.returncode == 0, done.stderr
        return done.stdout

    def error(self, *args: str, stdin: str = "") -> tuple[int, dict]:
        done = self.run(*args, stdin=stdin)
        assert done.stdout == ""
        return done.returncode, json.loads(done.stderr)["error"]

    def terminal(self, *args: str, answers: dict[str, str] | None = None) -> tuple[int, str]:
        """Runs on a terminal, and types each answer when its prompt appears."""
        pid, fd = pty.fork()
        if pid == 0:
            os.chdir(self.cwd)
            os.execve(KRED, [str(KRED), *args], self.env)
        waiting = dict(answers or {})
        seen, unmatched = "", ""
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            if select.select([fd], [], [], 0.1)[0]:
                try:
                    chunk = os.read(fd, 65536).decode()
                except OSError:
                    break
                if not chunk:
                    break
                seen += chunk
                unmatched += chunk
            for prompt in [p for p in waiting if p in unmatched]:
                unmatched = unmatched.split(prompt, 1)[1]
                # The prompt can appear just before echo is turned off.
                while termios.tcgetattr(fd)[3] & termios.ECHO and prompt not in ECHOED:
                    time.sleep(0.01)
                os.write(fd, waiting.pop(prompt).encode())
        else:
            os.kill(pid, signal.SIGKILL)
            pytest.fail(f"timed out: {seen}")
        os.close(fd)
        assert not waiting, seen
        return os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]), seen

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
