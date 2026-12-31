"""`delete` and `purge`."""

import json
import socket
import struct

from harness import SECRET

BODY = json.dumps({"key": SECRET})
CONFIRM = "to confirm:"


def create(host, uri):
    host.ok("create", uri, "--from-json", "-", stdin=BODY)


def names(host, uri="kred://test"):
    return [line for line in host.ok("ls", uri).splitlines() if not line.startswith(" ")]


def purge(host, uri, answer):
    return host.terminal("purge", uri, answers={CONFIRM: answer + "\n"})


def test_deleted_records_can_be_seen_but_not_read(host):
    host.auth()
    (host.cwd / "kred.toml").write_text('[env]\nKEY = "kred://test/_trash/a/r#key"\n')
    create(host, "kred://test/a/r")
    done = host.run("delete", "kred://test/a/r")
    assert (done.returncode, done.stdout) == (0, "")
    assert done.stderr == "Moved to kred://test/_trash/a/r\n"
    assert names(host) == ["_trash/a/r"]
    assert host.error("get", "kred://test/a/r")[0] == 80
    for uri in ["kred://test/_trash/a/r", "kred://test/_trash/a/r#key"]:
        assert host.error("get", uri)[0] == 82

    host.terminal("allow", answers={"[y/N]": "y\n"})
    host.ok("auth")
    assert host.error("run", "--", "true")[0] == 82
    assert host.error("env")[0] == 82

    status, error = host.error("delete", "kred://test/_trash/a/r")
    assert (status, error["hint"]) == (64, "use kred purge to delete it permanently")
    # The name is free again, and the trash keeps both.
    create(host, "kred://test/a/r")
    host.ok("delete", "kred://test/a/r")
    assert len(names(host)) == 2
    assert host.error("delete", "kred://test")[0] == 64
    assert host.error("delete", "kred://test/a/r#key")[0] == 64


def test_purge_needs_the_records_name_typed(host):
    host.auth()
    create(host, "kred://test/a/r")
    assert host.error("purge", "kred://test/a/r")[0] == 64  # not a terminal
    for answer in ["", "y", "a/r"]:
        status, seen = purge(host, "kred://test/a/r", answer)
        assert status == 64 and "nothing was deleted" in seen
    assert names(host) == ["a/r"]

    status, seen = purge(host, "kred://test/a/r", "r")
    assert status == 0
    assert "for everyone it is shared with" in seen
    assert "Keeper may keep the record and its history" in seen
    assert "rotate it at its issuer" in seen
    assert SECRET not in seen
    assert names(host) == []
    assert host.keeper.load()["records"] == {}


def test_a_refused_purge_is_an_error(host):
    host.auth()
    create(host, "kred://test/r")
    host.keeper.change(purge_status="access_denied")
    status, seen = purge(host, "kred://test/r", "r")
    assert status == 82 and "Deleted" not in seen
    assert names(host) == ["r"]


def test_the_daemon_accepts_each_confirmation_once(host):
    """Talks to the daemon directly, as a program that skips the question would."""
    with host.config.open("a") as file:
        file.write('[vaults.mem]\nbackend = "memory"\n')
    host.ok("auth", "--vault", "mem")
    for name in ["r", "s", "t"]:
        create(host, f"kred://mem/{name}")

    def ask(op, name, **args):
        message = {"version": 4, "op": op, "uri": f"kred://mem/{name}", **args}
        body = json.dumps(message).encode()
        with socket.socket(socket.AF_UNIX) as sock:
            sock.connect(str(host.runtime / "kred" / "kred.sock"))
            sock.sendall(struct.pack(">I", len(body)) + body)
            with sock.makefile("rb") as file:
                return json.loads(file.read(struct.unpack(">I", file.read(4))[0]))["result"]

    def token(name):
        return ask("confirm", name)["Ok"]["confirm"]["token"]

    assert ask("purge", "r", token="")["Err"]["code"] == "DENIED"
    for_r = token("r")
    assert ask("purge", "s", token=for_r)["Err"]["code"] == "DENIED"
    assert ask("purge", "r", token=for_r)["Err"]["code"] == "DENIED"  # used up
    for_r = token("r")
    assert ask("purge", "r", token=for_r) == {"Ok": "done"}
    create(host, "kred://mem/r")
    assert ask("purge", "r", token=for_r)["Err"]["code"] == "DENIED"
    assert sorted(names(host, "kred://mem")) == ["r", "s", "t"]


def test_memory_vaults_have_a_trash_too(host):
    with host.config.open("a") as file:
        file.write('[vaults.mem]\nbackend = "memory"\n')
    host.ok("auth", "--vault", "mem")
    create(host, "kred://mem/r")
    host.ok("delete", "kred://mem/r")
    assert host.error("get", "kred://mem/_trash/r")[0] == 82
    status, seen = purge(host, "kred://mem/_trash/r", "r")
    assert status == 0 and "Keeper" not in seen
    assert names(host, "kred://mem") == []


def test_deleting_is_in_the_audit_log(host):
    host.auth()
    create(host, "kred://test/r")
    host.ok("delete", "kred://test/r")
    purge(host, "kred://test/_trash/r", "r")
    text = (host.dir / ".local" / "state" / "kred" / "audit.jsonl").read_text()
    entries = [json.loads(line) for line in text.splitlines()][-3:]
    assert [(e["event"], e["uri"], e["result"]) for e in entries] == [
        ("delete", "kred://test/r", "ok"),
        ("confirm", "kred://test/_trash/r", "ok"),
        ("purge", "kred://test/_trash/r", "ok"),
    ]
    assert SECRET not in text
