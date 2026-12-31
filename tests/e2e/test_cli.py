"""Reading and writing records, unlocking, and locking."""

import json
import subprocess
import time

from harness import KRED, SECRET, fake_keeper, wait_for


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


def test_ls_shows_only_fields_that_have_a_value(host):
    host.auth()
    # Keeper's login type has login, password and url, which stay empty here.
    host.ok("create", "kred://test/r", "--from-json", "-", stdin='{"foo":"1","password":"p"}')
    assert host.ok("ls", "kred://test/r") == "r\n  password\n  foo\n"
    host.ok(
        "update", "kred://test/r", "--unset", "password", "--from-json", "-", stdin='{"url":"u"}'
    )
    assert host.ok("ls", "--uri", "kred://test/r").splitlines() == [
        "kred://test/r",
        "kred://test/r#url",
        "kred://test/r#foo",
    ]
    assert host.ok("get", "kred://test/r") == '{"url":"u","foo":"1"}\n'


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


def test_update_takes_one_field_or_the_whole_record(host):
    host.auth()
    host.ok("create", "kred://test/r", "--from-json", "-", stdin='{"alpha":"beta","foo":"bar"}')
    for change, result in [
        ('{"alpha":"gamma"}', '{"alpha":"gamma","foo":"bar"}'),
        ('{"alpha":"gamma","foo":"silly"}', '{"alpha":"gamma","foo":"silly"}'),
    ]:
        assert host.ok("update", "kred://test/r", "--from-json", "-", stdin=change) == ""
        assert host.ok("get", "kred://test/r") == result + "\n"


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
    # The record belongs only to the vault with the inner root.
    assert "kred-test" not in host.ok("ls", "kred://My%2Fall")
    assert host.error("get", "kred://My%2Fall/kred-test/r")[0] == 80
    create = ("create", "kred://My%2Fall/kred-test/new", "--from-json", "-")
    assert host.error(*create, stdin='{"a":"b"}')[0] == 82


def test_piped_input_needs_a_flag_and_the_error_says_so(host):
    host.auth()
    body = '{"a":"1"}'
    host.ok("create", "kred://test/r", "--from-json", "-", stdin=body)
    for command in [("create", "kred://test/new"), ("update", "kred://test/r")]:
        status, error = host.error(*command, stdin='{"a":"2"}')
        assert status == 64 and "nothing was written" in error["message"]
        assert "--from-json -" in error["hint"]
    assert host.ok("get", "kred://test/r") == body + "\n"
    assert host.error("get", "kred://test/new")[0] == 80


def test_two_records_with_one_name_are_ambiguous(host):
    folder = host.keeper.add_folder("kred-test")
    twin = {"type": "login", "title": "twin", "fields": [], "custom": []}
    uris = {f"kred://test/~{host.keeper.add_record(twin, folder)}" for _ in range(2)}
    host.auth()
    status, error = host.error("get", "kred://test/twin")
    assert (status, error["code"], set(error["candidates"])) == (84, "AMBIGUOUS", uris)
    for uri in uris:
        host.ok("get", uri)


def test_records_made_in_keeper(host):
    folder = host.keeper.add_folder("kred-test")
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


def test_lock_stops_a_worker_that_is_waiting_for_keeper(host):
    host.auth()
    host.keeper.change(hangs=True)
    command = [KRED, "auth", "--vault", "test"]
    waiting = subprocess.Popen(command, env=host.env, stderr=subprocess.DEVNULL)
    time.sleep(0.5)
    assert waiting.poll() is None and host.processes()
    host.ok("lock")
    wait_for(lambda: not host.processes())
    assert waiting.wait(5) == 1


def test_warm_reads_are_fast(host):
    host.auth()
    host.ok("create", "kred://test/r", "--from-json", "-", stdin='{"a":"b"}')
    times = []
    for _ in range(20):
        start = time.monotonic()
        host.ok("get", "kred://test/r")
        times.append(time.monotonic() - start)
    assert sorted(times)[18] < 0.5
