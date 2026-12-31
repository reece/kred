"""`status`, `config check`, and the audit log."""

import json
import re
import shutil
import sys
import time

from harness import KRED, wait_for

BODY = '{"a":"canary-value"}'
YES = {"[y/N]": "y\n"}


def write_manifest(host):
    path = host.cwd / "kred.toml"
    path.write_text('[env]\nA = "kred://test/r#a"\n')
    return path


def log(host):
    path = host.dir / ".local" / "state" / "kred" / "audit.jsonl"
    return [json.loads(line) for line in path.read_text().splitlines()]


def test_status(host):
    assert host.ok("status").splitlines()[1:] == ["Everything is locked."]
    host.auth("--vault", "test", "--idle", "90s", "--ttl", "1h")
    path = write_manifest(host)
    host.terminal("allow", answers=YES)
    host.terminal("auth")
    version, vault, manifest = host.ok("status").splitlines()
    assert version == host.ok("--version").strip()
    assert re.fullmatch(
        rf"Unlocked records in {re.escape(str(path))}, to read: "
        r"for 1[45]m if unused, (8h 0m|7h 59m) at most",
        manifest,
    )
    assert re.fullmatch(
        r"Unlocked vault test, to read and write: for 1m if unused, (1h 0m|59m) at most", vault
    )


def test_asking_for_the_status_does_not_keep_a_vault_unlocked(host):
    host.auth("--vault", "test", "--idle", "2s")
    wait_for(lambda: "locked." in host.ok("status"))


def test_config_check(host):
    assert host.ok("config", "check") == (
        f"{host.config}\n"
        "  mask is auto\n"
        "  vault My/all is all of Keeper\n"
        "  vault test is Keeper folder kred-test\n"
        "  note: records in test are not also in My/all\n"
        f"  the Keeper worker is in {host.dir}/python\n"
    )
    path = write_manifest(host)
    assert host.ok("config", "check").endswith(f"{path}\n  not approved\n")
    host.terminal("allow", answers=YES)
    assert host.ok("config", "check").endswith(f"{path}\n  approved\n")
    assert not host.processes()

    path.write_text('[env]\nA = "kred://nope/r#a"\n')
    assert host.error("config", "check")[0] == 85
    path.write_text("[env]\nPATH = 1\n")
    assert host.error("config", "check")[0] == 64
    path.unlink()
    (host.dir / "python").write_text("#!/bin/sh\nexit 1\n")
    assert host.error("config", "check")[0] == 88
    host.config.write_text("[nope]\n")
    assert host.error("config", "check")[0] == 64


def test_without_a_setting_the_worker_is_in_the_python_beside_kred(host):
    text = host.config.read_text()
    host.config.write_text(text[text.index("[vaults.test]") :])
    kred = host.dir / "bin" / "kred"
    kred.parent.mkdir()
    shutil.copy(KRED, kred)
    done = host.command(kred, "config", "check")
    assert done.returncode == 64
    assert f"no Python beside {kred}" in done.stderr

    python = kred.with_name("python")
    (host.dir / "python").rename(python)
    # As `uv tool install` does, link to the command from a folder in PATH.
    link = host.dir / "kred"
    link.symlink_to(kred)
    done = host.command(link, "config", "check")
    assert f"the Keeper worker is in {python}\n" in done.stdout


def test_the_worker_imports_nothing_from_the_working_directory(host):
    planted = host.dir / "planted"
    for name in ["json.py", "keepercommander.py", "kred_keeper_worker.py"]:
        (host.cwd / name).write_text(f"open({str(planted)!r}, 'w')\n")
    host.env["PYTHONPATH"] = str(host.cwd)
    host.config.write_text(
        host.config.read_text().replace(str(host.dir / "python"), sys.executable)
    )
    assert f"the Keeper worker is in {sys.executable}" in host.ok("config", "check")
    assert not planted.exists()


def test_every_use_is_in_the_audit_log(host):
    host.auth()
    path = str(write_manifest(host))
    host.ok("create", "kred://test/r", "--from-json", "-", stdin=BODY)
    host.error("create", "kred://test/r", "--from-json", "-", stdin=BODY)
    host.ok("update", "kred://test/r", "--from-json", "-", stdin=BODY)
    host.ok("get", "kred://test/r#a")
    host.ok("ls", "kred://test")
    host.error("get", "kred://My%2Fall/r")
    host.terminal("allow", answers=YES)
    host.terminal("auth")
    host.ok("env")
    host.ok("run", "--", "true")
    host.ok("deny")
    host.ok("lock")

    entries = log(host)
    seen = [(e["event"], e["uri"], e["manifest"], e["result"]) for e in entries]
    assert seen == [
        ("grant", "kred://test", None, "ok"),
        ("create", "kred://test/r", None, "ok"),
        ("create", "kred://test/r", None, "CONFLICT"),
        ("update", "kred://test/r", None, "ok"),
        ("get", "kred://test/r#a", None, "ok"),
        ("list", "kred://test", None, "ok"),
        ("get", "kred://My%2Fall/r", None, "AUTH_REQUIRED"),
        ("allow", None, path, "ok"),
        ("grant", None, path, "ok"),
        ("get", "kred://test/r#a", path, "ok"),
        ("get", "kred://test/r#a", path, "ok"),
        ("deny", None, path, "ok"),
        ("revoke", None, path, "ok"),
        ("lock", None, None, "ok"),
    ]
    assert all(e["client_pid"] > 0 for e in entries)
    now = time.strftime("%Y-%m-%dT%H", time.gmtime())
    assert entries[-1]["ts"][:13] <= now


def test_expiry_is_in_the_audit_log(host):
    host.auth("--vault", "test", "--idle", "1s")
    wait_for(lambda: log(host)[-1]["event"] == "expire")
    assert log(host)[-1]["uri"] == "kred://test"


def test_without_an_audit_log_only_reads_work(host):
    host.auth()
    host.ok("create", "kred://test/r", "--from-json", "-", stdin=BODY)
    state = host.dir / ".local" / "state" / "kred"
    state.rename(state.with_name("moved"))
    state.write_text("in the way")

    status, error = host.error("update", "kred://test/r", "--from-json", "-", stdin='{"a":"new"}')
    assert status == 1 and error["message"].startswith("nothing was changed")
    done = host.run("get", "kred://test/r")
    assert (done.returncode, done.stdout) == (0, '{"a":"canary-value"}\n')
    assert "warning: this could not be added to the audit log" in done.stderr


def test_no_credential_reaches_a_file(host):
    host.auth()
    write_manifest(host)
    host.terminal("allow", answers=YES)
    host.terminal("auth")
    create = ("create", "kred://test/r", "--from-json", "-")
    errors = [host.run(*create, stdin=BODY), host.run(*create, stdin=BODY)]
    host.ok("update", "kred://test/r", "--from-json", "-", stdin=BODY)
    host.ok("get", "kred://test/r")
    host.ok("run", "--", "true")
    assert "canary-value" in host.ok("env")
    errors += [host.run("get", "kred://test/r#nope"), host.run("get", "kred://test/nope")]
    host.ok("lock")
    assert not any("canary-value" in done.stdout + done.stderr for done in errors)
    for path in host.dir.rglob("*"):
        if path.is_file():
            assert not re.search(rb"canary-value|correct horse", path.read_bytes()), path
