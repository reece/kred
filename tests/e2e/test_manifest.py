"""kred.toml: approval, scoped unlocking, `run` and `env`."""

import json
import os
import shutil
import signal
import subprocess
from pathlib import Path

import pytest
from harness import KRED, wait_for

VALUE = "a b\t$HOME `id` \"q\" 'q' \\' \\\\ é\nlast line\n\n"
MANIFEST = """
[env]
APP_ID = "kred://test/Work/Acme%20API#app_id"
APP_SECRET = "kred://test/Work/Acme%20API#secret"

[expand]
"kred://test/db" = "DB_"
"""
YES = {"[y/N]": "y\n"}
SNIPPET = """
watch_file kred.toml
kred_out="$(kred env)" || exit 1
eval "$kred_out"
unset kred_out
"""


@pytest.fixture
def project(host):
    """A host with two records, a manifest that isn't approved, and no unlocked vault."""
    host.keeper.change(persistent_login=True)  # so only this login needs a password
    host.auth()
    for name, fields in {
        "Work/Acme API": {"app_id": "123", "secret": VALUE},
        "db": {"user.name": "me", "password": "p"},
        "other": {"a": "b"},
    }.items():
        stdin = json.dumps(fields)
        host.ok("create", f"kred://test/{name}", "--from-json", "-", stdin=stdin)
    host.ok("lock")
    wait_for(lambda: not host.processes())
    (host.cwd / "kred.toml").write_text(MANIFEST)
    return host


def allow(host, *args):
    status, seen = host.terminal("allow", *args, answers=YES)
    assert status == 0, seen
    return seen


def auth(host, *args):
    status, seen = host.terminal("auth", *args)
    assert status == 0, seen
    return seen


def unlock(host):
    allow(host)
    auth(host)


def test_run_and_env(project):
    path = project.cwd / "kred.toml"
    seen = allow(project)
    assert seen.splitlines()[:5] == [
        str(path),
        "  APP_ID = kred://test/Work/Acme%20API#app_id",
        "  APP_SECRET = kred://test/Work/Acme%20API#secret",
        "  DB_* = every field of kred://test/db",
        "  vault test is Keeper folder kred-test",
    ]
    status, error = project.error("run", "--", "true")
    assert (status, error["hint"]) == (81, "run kred auth")
    assert f"Unlocked the records in {path}" in auth(project)

    script = "import json, os; print(json.dumps(dict(os.environ)))"
    seen = json.loads(project.ok("run", "--", "python3", "-c", script))
    expected = {"APP_ID": "123", "APP_SECRET": VALUE, "DB_USER_NAME": "me", "DB_PASSWORD": "p"}
    assert {k: seen[k] for k in expected} == expected
    assert seen["HOME"] == project.env["HOME"]

    # Found from a subdirectory too.
    project.cwd = project.cwd / "sub"
    project.cwd.mkdir()
    assert "export APP_ID='123'\n" in project.ok("env")


@pytest.mark.parametrize("shell", ["sh", "bash", "zsh", "fish"])
def test_values_survive_each_shell(project, shell):
    if not shutil.which(shell):
        pytest.skip(f"{shell} is not installed")
    unlock(project)
    load = 'out="$(kred env)" || exit 1; eval "$out"'
    if shell == "fish":
        load = "kred env --shell fish | source"
    project.env["PATH"] = f"{KRED.parent}:{project.env['PATH']}"
    done = project.command(shell, "-c", f"{load}; printenv APP_SECRET DB_PASSWORD")
    assert done.stdout == f"{VALUE}\np\n", done.stderr


def test_a_command_keeps_its_own_status_and_signals(project):
    unlock(project)
    assert project.run("run", "--", "sh", "-c", "exit 81").returncode == 81
    assert project.run("run", "--", "sh", "-c", "kill -TERM $$").returncode == -signal.SIGTERM
    # Arguments are passed as they are.
    assert project.ok("run", "--", "printf", "%s|", "--mask", "a b", "") == "--mask|a b||"
    limits = [
        subprocess.run([*prefix, "sh", "-c", "ulimit -Sc; ulimit -Hc"], **options).stdout
        for prefix, options in [
            ([], {"capture_output": True}),
            ([KRED, "run", "--"], {"capture_output": True, "env": project.env, "cwd": project.cwd}),
        ]
    ]
    assert limits[0] == limits[1]
    assert project.error("run", "--", "no-such-command")[0] == 64

    process = subprocess.Popen([KRED, "run", "--", "sleep", "60"], env=project.env, cwd=project.cwd)
    wait_for(lambda: b"sleep" in Path(f"/proc/{process.pid}/cmdline").read_bytes()[:5])
    process.send_signal(signal.SIGINT)
    assert process.wait(5) == -signal.SIGINT


def test_a_manifest_needs_approval_again_after_any_change(project):
    path = project.cwd / "kred.toml"
    for command in [("auth",), ("env",), ("run", "--", "true"), ("env", "--manifest", path)]:
        status, error = project.error(*command)
        assert (status, error["code"]) == (86, "NOT_ALLOWED")
        assert error["message"] == f"{path} is not approved"
        assert error["hint"] == f"run kred allow '{path}'"

    assert project.error("allow")[0] == 64
    assert project.terminal("allow", answers={"[y/N]": "\n"})[0] == 64
    assert project.error("env")[0] == 86

    unlock(project)
    project.ok("env")
    path.write_text(MANIFEST + "# changed\n")
    status, error = project.error("env")
    assert (status, error["message"]) == (86, f"{path} has changed since it was approved")
    # Approving the new content drops the grant for the old one.
    allow(project)
    assert project.error("env")[0] == 81
    auth(project)
    project.ok("env")

    project.ok("deny")
    assert project.error("env")[0] == 86
    assert project.error("get", "kred://test/db")[0] == 81

    # A copy elsewhere isn't approved, and a link to an approved file is.
    allow(project)
    other = project.cwd / "copy.toml"
    shutil.copy(path, other)
    assert project.error("env", "--manifest", other)[0] == 86
    other.unlink()
    other.symlink_to(path)
    assert project.error("env", "--manifest", other)[0] == 81
    path.unlink()
    project.ok("deny", path)


def test_a_manifest_unlocks_only_its_records_and_only_to_read(project):
    unlock(project)
    assert json.loads(project.ok("get", "kred://test/db")) == {"user.name": "me", "password": "p"}
    assert project.ok("get", "kred://test/Work/Acme API#app_id") == "123"
    assert project.ok("ls", "kred://test/db").splitlines()[0] == "db"
    for command in ["ls", "get"]:
        for uri in ["kred://test/other", "kred://test/Work", "kred://test", "kred://My%2Fall/x"]:
            assert project.error(command, uri)[0] == 81, uri
    change = ("--from-json", "-")
    for command in ["create", "update"]:
        assert project.error(command, "kred://test/db", *change, stdin='{"a":"b"}')[0] == 81

    # Both kinds of grant can be held at once.
    auth(project, "--vault", "test")
    project.ok("get", "kred://test/other")
    project.ok("update", "kred://test/db", *change, stdin='{"password":"new"}')
    assert "DB_PASSWORD='new'" in project.ok("env")


def test_manifest_uris_are_read_only_as_written(project):
    # `get` finds this record from db/prod, but a manifest must not.
    auth(project, "--vault", "test")
    project.ok("create", "kred://test/db%2Fprod", "--from-json", "-", stdin='{"a":"b"}')
    project.ok("get", "kred://test/db/prod")
    (project.cwd / "kred.toml").write_text('[env]\nA = "kred://test/db/prod#a"\n')
    allow(project)
    status, error = project.error("env")
    assert status == 80
    assert error["message"].startswith("kred://test/db/prod#a: ")
    project.ok("lock")
    wait_for(lambda: not project.processes())
    unlock(project)
    assert project.error("get", "kred://test/db/prod#a")[0] == 80


def test_nothing_is_printed_or_run_unless_every_value_is_there(project):
    path = project.cwd / "kred.toml"
    for uri, code in [
        ("kred://test/db#nope", 80),
        ("kred://test/nope#a", 80),
        ("kred://nope/a#a", 85),
    ]:
        path.write_text(f'[env]\nA = "kred://test/db#password"\nB = "{uri}"\n')
        allow(project)
        auth(project, "--vault", "test")
        status, error = project.error("env")
        assert status == code and uri.split("#")[0].split("/")[2] in error["message"]
        assert project.error("run", "--", "echo", "ran")[0] == code


def test_values_reach_a_terminal_only_on_request(project):
    unlock(project)
    status, seen = project.terminal("env")
    assert status == 64 and "123" not in seen
    status, seen = project.terminal("env", "--mask=off")
    assert status == 0 and "export APP_ID='123'" in seen
    assert project.error("env", "--mask=on")[0] == 64


def test_another_manifest(project):
    path = project.cwd / "it's prod.toml"
    path.write_text('[env]\nA = "kred://test/other#a"\n')
    (project.cwd / "kred.toml").unlink()
    assert project.error("env")[0] == 64
    assert project.error("auth")[1]["hint"] == "or give a vault with --vault"
    allow(project, path)
    status, error = project.error("env", "--manifest", path)
    assert status == 81
    done = project.command("sh", "-c", f"printf %s {error['hint'].split('--manifest ')[1]}")
    assert done.stdout == str(path)
    auth(project, "--manifest", path)
    assert project.ok("env", "--manifest", path) == "export A='b'\n"


def test_auth_fetches_changes_made_in_keeper(project):
    unlock(project)
    [uid] = [
        uid
        for uid in project.keeper.load()["records"]
        if project.keeper.record_data(uid)["title"] == "db"
    ]
    data = project.keeper.record_data(uid)
    changed = json.loads(json.dumps(data).replace('["p"]', '["rotated"]'))
    project.keeper.edit_record(uid, changed)
    assert "DB_PASSWORD='p'" in project.ok("env")
    auth(project)
    assert "DB_PASSWORD='rotated'" in project.ok("env")


@pytest.mark.skipif(not shutil.which("direnv"), reason="direnv is not installed")
def test_direnv(project):
    project.env["PATH"] = f"{KRED.parent}:{project.env['PATH']}"
    (project.cwd / ".envrc").write_text(SNIPPET)
    assert project.command("direnv", "allow").returncode == 0
    allow(project)

    # Locked: direnv fails, instead of running the command without the variables.
    done = project.command("direnv", "exec", ".", "sh", "-c", "echo ran")
    assert (done.returncode != 0, done.stdout) == (True, "")
    assert "run kred auth" in done.stderr

    unlock(project)
    done = project.command("direnv", "exec", ".", "printenv", "APP_SECRET")
    assert done.stdout == VALUE + "\n"
    # A changed manifest is refused.
    (project.cwd / "kred.toml").write_text(MANIFEST + "\n")
    assert project.command("direnv", "exec", ".", "true").returncode != 0


def test_no_credential_reaches_the_state_directory(project):
    unlock(project)
    project.ok("env")
    state = project.dir / ".local" / "state" / "kred"
    files = list((state / "allowed").iterdir())
    assert len(files) == 1
    assert files[0].stat().st_mode & 0o777 == 0o600
    assert state.stat().st_mode & 0o777 == 0o700
    assert set(json.loads(files[0].read_text())) == {"path", "sha256"}
    assert os.path.realpath(project.cwd / "kred.toml") in files[0].read_text()
