"""How the daemon starts and stops, and whom it answers."""

import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import pytest
from harness import KRED, Host, wait_for

NOBODY = 65534


def exchange(path: Path, message: dict) -> dict:
    """Sends one message to the daemon, and returns its answer."""
    with socket.socket(socket.AF_UNIX) as sock:
        sock.connect(str(path))
        body = json.dumps(message).encode()
        sock.sendall(struct.pack(">I", len(body)) + body)
        with sock.makefile("rb") as file:
            [size] = struct.unpack(">I", file.read(4))
            return json.loads(file.read(size))


def start_daemon(host: Host) -> subprocess.Popen:
    process = subprocess.Popen([KRED, "daemon"], env=host.env, stdin=subprocess.DEVNULL)
    wait_for((host.runtime / "kred" / "kred.sock").exists)
    return process


def test_simultaneous_starts_share_one_daemon(host):
    running = [
        subprocess.Popen([KRED, "daemon"], env=host.env, stdin=subprocess.DEVNULL) for _ in range(5)
    ]
    wait_for(lambda: sum(p.poll() is None for p in running) == 1)
    assert [p.poll() for p in running if p.poll() is not None] == [0] * 4
    host.ok("lock")
    for p in running:
        assert p.wait(5) == 0


def test_an_unsafe_socket_directory_is_refused(host):
    (host.runtime / "kred").mkdir(mode=0o755)
    status, error = host.error("ls", "kred://test")
    assert status == 1
    assert "mode 0700" in error["message"]


def test_one_daemon_serves_every_runtime_directory(host):
    host.auth("--vault", "My/all")
    other = host.dir / "other"
    other.mkdir(mode=0o700)
    host.env["XDG_RUNTIME_DIR"] = str(other)
    host.ok("ls", "kred://My%2Fall")
    host.ok("lock")
    wait_for(lambda: not host.processes())
    # The first directory is gone, as after a reboot.
    host.runtime.rename(host.dir / "gone")
    process = subprocess.Popen([KRED, "daemon"], env=host.env, stdin=subprocess.DEVNULL)
    wait_for((other / "kred" / "kred.sock").exists)
    host.ok("lock")
    assert process.wait(5) == 0


def test_a_stale_socket_is_replaced(host):
    process = start_daemon(host)
    process.kill()
    process.wait()
    assert (host.runtime / "kred" / "kred.sock").exists()
    assert host.error("ls", "kred://test")[0] == 81
    host.auth()
    assert "vault test" in host.ok("status")


def test_the_daemon_exits_when_it_is_not_needed(host):
    started = time.monotonic()
    process = start_daemon(host)
    assert process.wait(20) == 0
    assert time.monotonic() - started >= 10


def test_lock_and_status_work_across_versions(host):
    process = start_daemon(host)
    path = host.runtime / "kred" / "kred.sock"
    answer = exchange(path, {"version": 999, "op": "get", "uri": "kred://test/r"})
    assert answer["result"]["Err"]["code"] == "USAGE"
    assert answer["result"]["Err"]["hint"] == "run kred lock, then kred auth"
    # These formats must never change.
    version = host.ok("--version").split()[1]
    answer = exchange(path, {"version": 999, "op": "status"})
    assert answer == {"result": {"Ok": {"status": {"version": version, "grants": []}}}}
    assert exchange(path, {"version": 999, "op": "lock"}) == {"result": {"Ok": "done"}}
    assert process.wait(5) == 0


def test_a_changed_root_must_be_unlocked_again(host):
    host.auth("--vault", "test", "--vault", "My/all")
    text = host.config.read_text()
    host.config.write_text(text.replace('root = "cred-test"', 'root = "elsewhere"'))
    host.terminal("auth", "--vault", "My/all")
    assert host.error("ls", "kred://test")[0] == 81
    host.ok("ls", "kred://My%2Fall")


@pytest.mark.skipif(os.getuid() != 0, reason="only root can act as another user")
def test_another_user_is_refused_in_both_directions():
    with tempfile.TemporaryDirectory() as path:
        os.chmod(path, 0o755)
        host = Host(Path(path))
        process = start_daemon(host)
        # File permissions alone would stop another user, so open them up.
        folder = host.runtime / "kred"
        sock = folder / "kred.sock"
        for opened in [host.runtime, folder]:
            opened.chmod(0o755)
        sock.chmod(0o666)
        ask = (
            "import socket, sys; s = socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); "
            "sys.exit(len(s.recv(1)))"
        )
        done = subprocess.run([sys.executable, "-c", ask, sock], user=NOBODY, timeout=10)
        assert done.returncode == 0  # the daemon closed the connection
        folder.chmod(0o700)
        host.ok("lock")
        process.wait(5)

        # Now another user listens at the daemon's path.
        sock.unlink()
        serve = (
            "import os, socket, sys, time; s = socket.socket(socket.AF_UNIX); s.bind(sys.argv[1]); "
            f"os.setuid({NOBODY}); s.listen(); print(flush=True); time.sleep(30)"
        )
        server = subprocess.Popen([sys.executable, "-c", serve, sock], stdout=subprocess.PIPE)
        server.stdout.readline()
        try:
            status, error = host.error("get", "kred://test/r")
            assert status == 1
            assert error["message"] == "the other side belongs to another user"
        finally:
            server.kill()
            server.wait()
