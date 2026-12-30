"""Drives the built `kred` binary on a pseudo-terminal, with the real daemon and
worker, and a stand-in for Keeper's server (see tests/fake/)."""

import json
import os
import pty
import re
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
SECRET = "s3cr=t \"'$x é"


class Host:
    """A user's home, runtime directory, and Keeper account."""

    def __init__(self, tmp_path: Path) -> None:
        self.dir = tmp_path
        self.runtime = tmp_path / "run"
        self.runtime.mkdir(mode=0o700)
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
        return subprocess.run(
            [KRED, *args], input=stdin, capture_output=True, text=True, env=self.env, timeout=30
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
                while termios.tcgetattr(fd)[3] & termios.ECHO and prompt != "email":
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


@pytest.fixture
def host(tmp_path):
    host = Host(tmp_path)
    yield host
    host.run("lock")


def wait_for(condition) -> None:
    deadline = time.monotonic() + 15
    while not condition():
        assert time.monotonic() < deadline, "timed out"
        time.sleep(0.05)


def test_write_and_read_back(host):
    host.auth()
    payload = {"app_id": "123", "API_KEY": SECRET, "password": "p", "list": ["a", "b"]}
    host.ok("create", "kred://test/Work/Acme API", "--from-json", "-", stdin=json.dumps(payload))

    output = host.ok("get", "kred://test/Work/Acme%20API")
    assert json.loads(output) == payload
    assert host.ok("get", "kred://test/Work/Acme API#API_KEY") == SECRET
    assert host.ok("get", "kred://test/Work/Acme API#list") == '["a","b"]'
    assert host.ok("ls") == "My/all (keeper)\ntest (keeper)\n"
    assert host.ok("ls", "kred://test").splitlines()[0] == "Work/Acme API"
    assert "kred://test/Work/Acme%20API#app_id" in host.ok("ls", "--uri", "kred://test/Work")

    # The output is valid input.
    host.ok("create", "kred://test/copy", "--from-json", "-", stdin=output)
    assert json.loads(host.ok("get", "kred://test/copy")) == payload

    change = ("update", "kred://test/copy", "--unset", "app_id", "--from-json", "-")
    host.ok(*change, stdin='{"password":"new","added":"x"}')
    expected = {"API_KEY": SECRET, "password": "new", "list": ["a", "b"], "added": "x"}
    assert json.loads(host.ok("get", "kred://test/copy")) == expected
    assert json.loads(host.ok("get", "kred://test/Work/Acme API")) == payload


def test_prompt_never_shows_values(host):
    host.auth()
    lines = f"app_id=123\nbad line hunter2\nAPI_KEY={SECRET}\n\n"
    status, seen = host.terminal(
        "create", "kred://test/r", "--prompt", answers={"empty line.": lines}
    )
    assert status == 0, seen
    assert "app_id=********" in seen and "API_KEY=********" in seen
    assert "Not accepted: the line has no =" in seen
    assert SECRET not in seen and "hunter2" not in seen and "123" not in seen
    assert json.loads(host.ok("get", "kred://test/r")) == {"app_id": "123", "API_KEY": SECRET}

    status, _ = host.terminal(
        "create", "kred://test/cancelled", "--prompt", answers={"empty line.": "a=b\n\x03"}
    )
    assert status == 64
    assert host.error("get", "kred://test/cancelled")[0] == 80
    assert host.error("create", "kred://test/x", "--prompt")[0] == 64


def test_values_are_masked_on_a_terminal(host):
    host.auth()
    host.ok("create", "kred://test/r", "--from-json", "-", stdin='{"a":"hunter2\\u001b[2J"}')
    assert host.terminal("get", "kred://test/r") == (0, '{"a":"********"}\r\n')
    assert host.terminal("get", "kred://test/r#a") == (0, "********\r\n")
    shown = host.terminal("get", "--mask=off", "kred://test/r#a")
    assert shown == (0, "hunter2\\u001b[2J\r\n")
    assert host.ok("get", "--mask=on", "kred://test/r") == '{"a":"********"}\n'
    masked = host.ok("get", "--mask=on", "kred://test/r")
    status, error = host.error("update", "kred://test/r", "--from-json", "-", stdin=masked)
    assert (status, error["code"]) == (64, "USAGE")


def test_errors_have_their_own_exit_status(host):
    secret = '{"a":"hunter2"}'
    status, error = host.error("get", "kred://test/r")
    assert (status, error["code"]) == (81, "AUTH_REQUIRED")
    assert error["hint"] == "run kred auth --vault 'test'"
    host.auth()
    assert host.error("get", "kred://test/r")[0] == 80
    assert host.error("get", "kred://My%2Fall/r")[0] == 81
    assert host.error("get", "kred://My/all/r")[1]["hint"] == "write kred://My%2Fall"
    assert host.error("get", "kred://nope/r")[0] == 85
    assert host.error("get", "test/r")[0] == 64
    assert host.error("get")[0] == 64
    host.ok("create", "kred://test/r", "--from-json", "-", stdin=secret)
    assert host.error("create", "kred://test/r", "--from-json", "-", stdin=secret)[0] == 83
    assert host.error("get", "kred://test/r#b")[0] == 80


def test_nothing_outside_the_root_is_reachable(host):
    outside = host.keeper.add_record(
        {"type": "login", "title": "private", "fields": [], "custom": []}
    )
    host.auth("--vault", "test", "--vault", "My/all")
    host.ok("create", "kred://test/r", "--from-json", "-", stdin='{"a":"b"}')
    assert host.ok("ls", "--uri", "kred://test").startswith("kred://test/r\n")
    assert host.error("get", f"kred://test/~{outside}")[0] == 80
    update = ("update", f"kred://test/~{outside}", "--from-json", "-")
    assert host.error(*update, stdin='{"a":"b"}')[0] == 80
    assert "private" in host.ok("ls", "kred://My%2Fall")
    assert host.ok("get", "kred://My%2Fall/cred-test/r") == '{"a":"b"}\n'


def test_records_made_in_keeper(host):
    folder = host.keeper.add_folder("cred-test")
    uid = host.keeper.add_record(
        {
            "type": "databaseCredentials",
            "title": "db/prod",
            "notes": "keep",
            "fields": [
                {"type": "host", "value": [{"hostName": "h", "port": "1"}]},
                {"type": "password", "value": ["p"], "privacyScreen": True},
            ],
            "custom": [{"type": "text", "label": "API Key", "value": ["k"]}],
        },
        folder,
    )
    host.auth()
    done = host.run("get", "kred://test/db/prod")
    assert json.loads(done.stdout) == {"password": "p", "api_key": "k"}
    assert done.stderr == "warning: fields that don't hold plain text: host\n"
    assert host.error("get", "kred://test/db%2Fprod#host")[0] == 87
    host.ok("update", "kred://test/db/prod", "--from-json", "-", stdin='{"password":"new"}')
    data = host.keeper.record_data(uid)
    assert data["notes"] == "keep"
    assert data["fields"][0]["value"] == [{"hostName": "h", "port": "1"}]
    assert data["fields"][1] == {"type": "password", "value": ["new"], "privacyScreen": True}


def test_one_login_serves_every_vault_until_lock(host):
    host.auth()
    # The worker is running, so this asks for nothing.
    status, seen = host.terminal("auth", "--vault", "My/all")
    assert (status, seen) == (0, "Unlocked My/all\r\n")
    assert host.processes()
    host.ok("lock")
    wait_for(lambda: not host.processes())
    assert host.error("ls", "kred://test")[0] == 81
    host.ok("lock")


def test_persistent_login_needs_no_password_the_second_time(host):
    host.keeper.change(persistent_login=True)
    host.auth()
    host.ok("lock")
    status, seen = host.terminal("auth", "--vault", "test")
    assert status == 0, seen
    assert "assword:" not in seen


def test_grants_expire(host):
    host.auth("--vault", "test", "--idle", "2s")
    time.sleep(2.5)
    assert host.error("ls", "kred://test")[0] == 81
    wait_for(lambda: not host.processes())


def test_a_lost_session_locks_everything(host):
    host.auth()
    host.keeper.expire_sessions()
    body = '{"a":"b"}'
    status, error = host.error("create", "kred://test/r", "--from-json", "-", stdin=body)
    assert (status, error["code"]) == (81, "AUTH_REQUIRED")
    wait_for(lambda: not host.processes())
    answers = {"Password:": fake_keeper.PASSWORD + "\n"}
    assert host.terminal("auth", "--vault", "test", answers=answers)[0] == 0
    host.ok("create", "kred://test/r", "--from-json", "-", stdin=body)


def test_a_failed_login_unlocks_nothing(host):
    # A wrong password can be retried, and an empty one cancels.
    answers = {"email": fake_keeper.EMAIL + "\n", "Password:": "hunter2\n", "re-enter": "\n"}
    status, seen = host.terminal("auth", "--vault", "test", answers=answers)
    assert status == 81, seen
    assert "hunter2" not in seen
    assert host.error("ls", "kred://test")[0] == 81


def test_an_unsafe_socket_directory_is_refused(host):
    (host.runtime / "kred").mkdir(mode=0o755)
    status, error = host.error("ls", "kred://test")
    assert status == 1
    assert "mode 0700" in error["message"]


def test_simultaneous_starts_share_one_daemon(host):
    running = [
        subprocess.Popen([KRED, "daemon"], env=host.env, stdin=subprocess.DEVNULL) for _ in range(5)
    ]
    wait_for(lambda: sum(p.poll() is None for p in running) == 1)
    assert [p.poll() for p in running if p.poll() is not None] == [0] * 4
    host.ok("lock")
    for p in running:
        assert p.wait(5) == 0


def test_no_credential_reaches_a_file_or_a_command_line(host):
    host.auth()
    host.ok("create", "kred://test/r", "--from-json", "-", stdin='{"a":"canary-value"}')
    host.ok("get", "kred://test/r")
    host.error("create", "kred://test/r", "--from-json", "-", stdin='{"a":"canary-value"}')
    for path in host.dir.rglob("*"):
        if path.is_file():
            assert not re.search(rb"canary-value|correct horse", path.read_bytes()), path


def test_warm_reads_are_fast(host):
    host.auth()
    host.ok("create", "kred://test/r", "--from-json", "-", stdin='{"a":"b"}')
    times = []
    for _ in range(20):
        start = time.monotonic()
        host.ok("get", "kred://test/r")
        times.append(time.monotonic() - start)
    assert sorted(times)[18] < 0.5
