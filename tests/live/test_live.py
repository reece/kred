"""What only Keeper's real server can confirm. See conftest.py for the limits.

The tests share one record, and the last one deletes it.
"""

import json
import time


def test_a_new_record_reads_back(live, record):
    assert live.ok("ls", record).splitlines()[1:] == ["  alpha", "  foo"]
    assert json.loads(live.ok("get", record)) == {"alpha": "beta", "foo": "bar"}


def test_reads_are_fast(live, record):
    times = []
    for _ in range(20):
        start = time.monotonic()
        live.ok("get", record)
        times.append(time.monotonic() - start)
    assert sorted(times)[18] < 0.5  # the 95th percentile


def test_update_takes_one_field_or_the_whole_record(live, record):
    for change in [{"alpha": "gamma"}, {"alpha": "gamma", "foo": "silly"}]:
        before = json.loads(live.ok("get", record))
        live.ok("update", record, "--from-json", "-", stdin=json.dumps(change))
        assert json.loads(live.ok("get", record)) == before | change


def test_run_gives_a_command_the_fields(live, record):
    (live.cwd / "kred.toml").write_text(f'[env]\nFOO = "{record}#foo"\n')
    assert live.terminal("allow", answers={"[y/N]": "y\n"})[0] == 0
    live.ok("auth")
    assert live.ok("run", "--", "printenv", "FOO").strip() == live.ok("get", f"{record}#foo")


def test_a_nested_vault_is_out_of_reach(live, record):
    nested = ("create", f"kred://live/inner/r-{live.id}", "--from-json", "-")
    assert live.error(*nested, stdin='{"a":"b"}')[0] == 82


def test_delete_then_purge(live, record):
    name = record.rsplit("/", 1)[1]
    live.ok("delete", record)
    assert live.error("get", record)[0] == 80
    trashed = f"kred://live/_trash/{name}"
    assert live.error("get", trashed)[0] == 82
    status, seen = live.purge(trashed)
    assert status == 0, seen
    assert live.records() == []
