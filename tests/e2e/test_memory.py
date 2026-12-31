"""Vaults in the daemon's memory, on a machine with no Keeper worker at all."""

import json

import pytest
from harness import SECRET, Host, wait_for

BODY = json.dumps({"key": SECRET, "id": "1"})


@pytest.fixture
def host(tmp_path):
    host = Host(tmp_path)
    host.config.write_text('[vaults.scratch]\nbackend = "memory"\n[vaults.b]\nbackend = "memory"\n')
    yield host
    host.run("lock")


def test_every_command_works_without_keeper(host):
    assert host.ok("ls") == "b (ephemeral)\nscratch (ephemeral)\n"
    assert "vault scratch is in memory, until the daemon exits" in host.ok("config", "check")
    assert host.error("ls", "kred://scratch")[0] == 81
    host.ok("auth", "--vault", "scratch")
    host.ok("create", "kred://scratch/f/r", "--from-json", "-", stdin=BODY)
    assert host.error("create", "kred://scratch/f/r", "--from-json", "-", stdin=BODY)[0] == 83
    assert json.loads(host.ok("get", "kred://scratch/f/r")) == json.loads(BODY)
    host.ok("update", "kred://scratch/f/r", "--unset", "id", "--from-json", "-", stdin='{"n":"2"}')
    assert json.loads(host.ok("get", "kred://scratch/f/r")) == {"key": SECRET, "n": "2"}
    listed = host.ok("ls", "kred://scratch").splitlines()
    assert listed[0] == "f/r" and "  key" in listed and "  n" in listed

    host.ok("auth", "--vault", "b")
    assert host.ok("ls", "kred://b") == ""
    assert host.error("get", "kred://b/~m1")[0] == 80

    (host.cwd / "kred.toml").write_text('[env]\nKEY = "kred://scratch/f/r#key"\n')
    host.terminal("allow", answers={"[y/N]": "y\n"})
    host.ok("auth")
    assert host.ok("run", "--", "printenv", "KEY") == SECRET + "\n"


def test_records_are_gone_after_lock(host):
    host.ok("auth", "--vault", "scratch")
    host.ok("create", "kred://scratch/r", "--from-json", "-", stdin=BODY)
    host.ok("lock")
    host.ok("auth", "--vault", "scratch")
    assert host.error("get", "kred://scratch/r")[0] == 80


def test_the_worker_stops_when_only_memory_is_unlocked(tmp_path):
    host = Host(tmp_path)
    with host.config.open("a") as file:
        file.write('[vaults.scratch]\nbackend = "memory"\n')
    host.auth("--vault", "test", "--idle", "1s")
    host.ok("auth", "--vault", "scratch")
    wait_for(lambda: not host.processes())
    host.ok("ls", "kred://scratch")
    host.ok("lock")
