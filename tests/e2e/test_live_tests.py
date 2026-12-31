"""Runs the tests in tests/live/ against the stand-in for Keeper's server."""

import sys

from kred_cli import ROOT


def live_tests(host, **env):
    host.env |= {"KRED_LIVE": "1", "KRED_LIVE_PYTHON": str(host.dir / "python"), **env}
    host.timeout = 120
    arguments = ["-m", "pytest", "-x", "-p", "no:cacheprovider", str(ROOT / "tests" / "live")]
    done = host.command(sys.executable, *arguments)
    return done.returncode, done.stdout + done.stderr


def save_login(host):
    host.keeper.change(persistent_login=True)
    host.auth()


def count(host, endpoint):
    return host.keeper.load()["calls"].count(endpoint)


def test_they_pass_and_leave_everything_else_alone(host):
    save_login(host)
    host.ok("create", "kred://test/mine", "--from-json", "-", stdin='{"a":"b"}')
    mine = host.keeper.load()["records"]
    host.keeper.change(calls=[])
    status, output = live_tests(host)
    assert status == 0 and "6 passed" in output, output
    assert host.keeper.load()["records"] == mine
    assert count(host, "authentication/start_login") == 1
    assert count(host, "vault/records_add") == 1
    assert count(host, "vault/records_update") == 2
    # The person's own daemon is still running and unlocked.
    assert "Unlocked vault test" in host.ok("status")
    # A second run makes no more folders.
    folders = host.keeper.load()["folders"].keys()
    assert live_tests(host)[0] == 0
    assert host.keeper.load()["folders"].keys() == folders


def test_they_never_ask_for_a_login(host):
    for prepare in [lambda: None, host.auth]:  # none saved, then one that needs the password
        prepare()
        host.keeper.change(calls=[])
        status, output = live_tests(host)
        assert status == 1 and "They need a login that resumes without a password" in output
        assert "test@example.com" not in output
        assert count(host, "vault/records_add") == count(host, "vault/sync_down") == 0


def test_they_clean_up_after_a_failure(host):
    save_login(host)
    host.keeper.change(refuses_updates=True)
    status, output = live_tests(host)
    assert status == 1 and "1 failed" in output and "Could not clean up" not in output
    assert host.keeper.load()["records"] == {}


def test_they_say_what_they_could_not_clean_up(host):
    save_login(host)
    host.keeper.change(purge_status="access_denied")
    status, output = live_tests(host)
    assert status == 1
    [uid] = host.keeper.load()["records"]
    name = host.keeper.record_data(uid)["title"]
    left = f"Could not clean up. Delete this from kred-test > kred-live-tests in Keeper's app: "
    assert f"{left}kred://live/_trash/{name}" in output
    # The next run stops before it writes anything.
    status, output = live_tests(host)
    assert status == 1 and "Records from an earlier run" in output and name in output
    assert list(host.keeper.load()["records"]) == [uid]


def test_they_are_skipped_unless_asked_for(host):
    status, output = live_tests(host, KRED_LIVE="")
    assert status == 0 and "6 skipped" in output
    assert host.keeper.load()["calls"] == []
