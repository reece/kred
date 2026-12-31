"""Runs the built `kred` binary, with or without a pseudo-terminal."""

import json
import os
import pty
import select
import signal
import subprocess
import termios
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[1]
# `just test-wheel` tests an installed kred instead.
KRED = Path(os.environ.get("KRED_BIN", ROOT / "target" / "debug" / "kred"))
# Prompts whose answers are shown.
ECHOED = {"email", "[y/N]", "to confirm:"}


class Cli:
    """`kred` with an environment, a working directory, and a time limit in seconds."""

    def __init__(self, env: dict[str, str], cwd: Path, timeout: int = 30) -> None:
        self.env = env
        self.cwd = cwd
        self.timeout = timeout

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
            timeout=self.timeout,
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
        deadline = time.monotonic() + self.timeout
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
