import json
import re
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parents[2] / "tests" / "fake"))

import fake_keeper  # noqa: E402
from kred_keeper_worker import session  # noqa: E402
from kred_keeper_worker.__main__ import handle  # noqa: E402
from kred_keeper_worker.vault import Vault  # noqa: E402


@pytest.fixture
def server(tmp_path):
    return fake_keeper.install(tmp_path / "keeper.json")


@pytest.fixture
def answers(monkeypatch):
    """Answers the login prompts, and counts them."""
    asked = []

    def answer(kind, value):
        return lambda *args, **kwargs: asked.append(kind) or value

    monkeypatch.setattr("keepercommander.auth.console_ui._is_interactive", lambda: True)
    monkeypatch.setattr("builtins.input", answer("email", fake_keeper.EMAIL))
    monkeypatch.setattr("getpass.getpass", answer("password", fake_keeper.PASSWORD))
    return asked


@pytest.fixture
def vault(server, answers):
    vault = Vault(session.login())
    vault.sync()
    return vault


def text(type_, *value, **extra):
    return {"type": type_, "value": list(value), **extra}


def call(vault, op, **args):
    return handle(vault, {"op": op, "nested": [], **args})


def test_first_login_asks_and_stores_only_in_the_keychain(server, answers, tmp_path):
    params = session.login()
    assert params.session_token
    assert answers == ["email", "password"]
    stored = json.loads(server.load()["keychain"]["KeeperCommander/kred"])
    assert {"device_token", "private_key", "clone_code", "user"} <= stored.keys()
    assert "password" not in stored
    assert [p.name for p in tmp_path.iterdir()] == ["keeper.json"]


def test_login_without_persistent_login_asks_for_the_password_again(server, answers):
    session.login()
    session.login()
    assert answers == ["email", "password", "password"]


def test_login_resumes_without_a_password_if_persistent_login_is_on(server, answers):
    server.change(persistent_login=True)
    session.login()
    session.login()
    session.login()
    assert answers == ["email", "password"]


def test_login_never_changes_account_settings_or_logs_out(server, answers):
    session.login()
    calls = server.load()["calls"]
    assert "setting/set_user_setting" not in calls
    assert "vault/logout_v3" not in calls


def test_login_fails_without_a_keychain(server, answers, monkeypatch):
    monkeypatch.setattr(session.loader, "is_os_keychain_available", lambda: False)
    with pytest.raises(session.WorkerError, match="no OS keychain"):
        session.login()


def test_login_fails_if_the_keychain_refuses(server, answers, monkeypatch, tmp_path):
    def refuse(*args):
        raise RuntimeError("locked")

    monkeypatch.setattr("keyring.set_password", refuse)
    monkeypatch.chdir(tmp_path)
    with pytest.raises(session.WorkerError, match="refused to store"):
        session.login()
    assert [p.name for p in tmp_path.iterdir()] == ["keeper.json"]


def test_lists_names_without_values(server, vault):
    work = server.add_folder("Work")
    uid = server.add_record(
        {
            "type": "login",
            "title": "db/prod",
            "fields": [text("login"), text("password", "hunter2")],
            "custom": [text("text", "x", label="API_KEY")],
        },
        server.add_folder("a/b", work),
    )
    vault.sync()
    reply = call(vault, "list", root=["Work"])
    assert reply == {
        "ok": [
            {
                "uid": uid,
                "folder": ["a/b"],
                "name": "db/prod",
                "fields": [
                    {"type": "login", "label": "", "value": []},
                    {"type": "password", "label": "", "value": [None]},
                ],
                "custom": [{"type": "text", "label": "API_KEY", "value": [None]}],
            }
        ]
    }
    assert "hunter2" not in json.dumps(reply)


def test_lists_only_current_typed_records(server, vault):
    server.add_record({"title": "old", "secret1": "x"}, version=2)
    server.add_record({"type": "login", "title": "Commander Service Mode Config"})
    vault.sync()
    assert call(vault, "list", root=[]) == {"ok": []}


def test_nothing_outside_the_root_is_reachable(server, vault):
    server.add_folder("Work")
    outside = server.add_record({"type": "login", "title": "private", "fields": [], "custom": []})
    vault.sync()
    assert call(vault, "list", root=["Work"]) == {"ok": []}
    for reply in (
        call(vault, "get", root=["Work"], uid=outside),
        call(vault, "update", root=["Work"], uid=outside, revision=1, fields=[], custom=[]),
        call(vault, "list", root=["Missing"]),
    ):
        assert reply["error"]["code"] == "NOT_FOUND"
    assert "vault/records_update" not in server.load()["calls"]


def test_a_nested_vault_has_its_records_to_itself(server, vault):
    prd = server.add_folder("prd", server.add_folder("Work"))
    uid = server.add_record({"type": "login", "title": "r", "fields": [], "custom": []}, prd)
    record = {"fields": [], "custom": []}
    vault.sync()
    outer = {"root": ["Work"], "nested": [["Work", "prd"]]}
    assert call(vault, "list", **outer) == {"ok": []}
    assert call(vault, "get", **outer, uid=uid)["error"]["code"] == "NOT_FOUND"
    for folder in [["prd"], ["prd", "sub"]]:
        reply = call(vault, "create", **outer, folder=folder, name="new", record=record)
        assert reply["error"]["code"] == "DENIED"
    [listed] = call(vault, "list", root=["Work", "prd"])["ok"]
    assert (listed["uid"], listed["folder"]) == (uid, [])


def test_a_record_that_is_also_elsewhere_is_only_read(server, vault):
    work, other = server.add_folder("Work"), server.add_folder("Other")
    uid = server.add_record({"type": "login", "title": "r", "fields": [], "custom": []}, work)
    server.link(uid, other)
    got = call(vault, "get", root=["Work"], uid=uid, fresh=True)["ok"]
    reply = call(vault, "update", root=["Work"], uid=uid, **got)
    assert reply["error"]["code"] == "DENIED"
    assert call(vault, "update", root=[], uid=uid, **got) == {"ok": None}


def test_creates_a_record_and_its_folders(server, vault):
    record = {"fields": [text("login", "me")], "custom": [text("secret", "v", label="app_cred")]}
    where = {"root": ["Work"], "folder": ["a/b", ".."], "record": record}
    reply = call(vault, "create", name="Acme API", **where)
    data = server.record_data(reply["ok"])
    assert data["type"] == "login"
    assert data["title"] == "Acme API"
    assert data["fields"] == [{"type": "login", "value": ["me"]}]
    assert data["custom"] == [{"type": "secret", "value": ["v"], "label": "app_cred"}]
    [listed] = call(vault, "list", root=["Work"])["ok"]
    assert (listed["folder"], listed["name"]) == (["a/b", ".."], "Acme API")

    # Existing folders are reused, and a duplicate is refused.
    folders = len(server.load()["folders"])
    assert "ok" in call(vault, "create", name="Other", **where)
    assert call(vault, "create", name="Acme API", **where)["error"]["code"] == "CONFLICT"
    assert len(server.load()["folders"]) == folders


def test_creates_inside_a_shared_folder(server, vault):
    server.add_shared_folder("Team")
    record = {"fields": [text("login", "me")], "custom": []}
    reply = call(vault, "create", root=["Team"], folder=["sub"], name="r", record=record)
    assert "ok" in reply
    [listed] = call(vault, "list", root=["Team"])["ok"]
    assert (listed["folder"], listed["name"]) == (["sub"], "r")


def test_update_keeps_everything_else(server, vault):
    original = {
        "type": "login",
        "title": "r",
        "notes": "keep me",
        "future": {"a": 1},
        "fields": [
            text("password", "old", required=True, privacyScreen=True),
            text("passkey", {"userId": "u"}),
        ],
        "custom": [],
    }
    uid = server.add_record(original)
    vault.sync()
    got = call(vault, "get", root=[], uid=uid, fresh=True)["ok"]
    got["fields"][0]["value"] = ["new"]
    assert call(vault, "update", root=[], uid=uid, **got) == {"ok": None}
    original["fields"][0]["value"] = ["new"]
    assert server.record_data(uid) == original
    assert call(vault, "get", root=[], uid=uid)["ok"]["fields"][0]["value"] == ["new"]


def test_an_edit_made_elsewhere_is_a_conflict(server, vault):
    uid = server.add_record({"type": "login", "title": "r", "fields": [], "custom": []})
    got = call(vault, "get", root=[], uid=uid, fresh=True)["ok"]
    theirs = {"type": "login", "title": "r", "fields": [text("login", "them")], "custom": []}
    server.edit_record(uid, theirs)
    # Not synced yet, so it is the server that refuses.
    assert call(vault, "update", root=[], uid=uid, **got)["error"]["code"] == "CONFLICT"
    assert "vault/records_update" in server.load()["calls"]
    # Synced, so the worker refuses.
    vault.sync()
    assert call(vault, "update", root=[], uid=uid, **got)["error"]["code"] == "CONFLICT"
    assert server.record_data(uid) == theirs


def test_an_expired_session_resumes_without_prompting(server, answers):
    server.change(persistent_login=True)
    vault = Vault(session.login())
    server.expire_sessions()
    assert call(vault, "list", root=[]) == {"ok": []}
    server.expire_sessions()
    record = {"fields": [], "custom": []}
    assert "ok" in call(vault, "create", root=["new"], folder=[], name="r", record=record)
    assert answers == ["email", "password"]


def test_an_expired_session_that_needs_a_password_is_auth_required(server, vault, answers):
    server.expire_sessions()
    assert call(vault, "get", root=[], uid="x", fresh=True)["error"]["code"] == "AUTH_REQUIRED"
    assert answers == ["email", "password"]


def test_errors_never_carry_commander_text(server, vault, monkeypatch):
    def fail(*args):
        raise RuntimeError("hunter2")

    monkeypatch.setattr("keepercommander.sync_down.sync_down", fail)
    reply = call(vault, "get", root=[], uid="x", fresh=True)
    assert reply["error"] == {"code": "BACKEND", "message": "Keeper request failed (RuntimeError)"}


def login_record(title):
    return {"type": "login", "title": title, "fields": [text("password", "x")], "custom": []}


def placed(server, uid):
    return [folder for folder, other, _ in server.load()["placements"] if other == uid]


def test_trash_keeps_the_folder_path_and_every_record(server, vault):
    work = server.add_folder("Work")
    deep = server.add_folder("a/b", work)
    first = server.add_record(login_record("r"), deep)
    second = server.add_record(login_record("r"), deep)
    assert call(vault, "trash", root=["Work"], uid=first) == {"ok": "r"}
    assert call(vault, "trash", root=["Work"], uid=second) == {"ok": f"r~{second}"}
    listed = call(vault, "list", root=["Work"])["ok"]
    assert {r["uid"]: (r["folder"], r["name"]) for r in listed} == {
        first: (["_trash", "a/b"], "r"),
        second: (["_trash", "a/b"], f"r~{second}"),
    }
    assert server.record_data(second) == login_record(f"r~{second}")


def test_trash_works_from_the_top_of_keeper_and_in_a_shared_folder(server, vault):
    top = server.add_record(login_record("top"))
    team = server.add_shared_folder("Team")
    shared = server.add_record(login_record("shared"), team)
    # Leaving the shared folder would take the record away from the team.
    refused = call(vault, "trash", root=[], uid=shared)
    assert refused["error"]["code"] == "DENIED"
    assert placed(server, shared) == [team]
    assert call(vault, "trash", root=[], uid=top) == {"ok": "top"}
    assert call(vault, "trash", root=["Team"], uid=shared) == {"ok": "shared"}
    [record] = call(vault, "list", root=["Team"])["ok"]
    assert record["folder"] == ["_trash"]


def test_trash_and_purge_stay_inside_the_vault(server, vault):
    work, other = server.add_folder("Work"), server.add_folder("Other")
    outside = server.add_record(login_record("outside"), other)
    linked = server.add_record(login_record("linked"), work)
    server.link(linked, other)
    before = server.load()["placements"]
    for op in ("trash", "purge"):
        assert call(vault, op, root=["Work"], uid=outside)["error"]["code"] == "NOT_FOUND"
        assert call(vault, op, root=["Work"], uid=linked)["error"]["code"] == "DENIED"
    record = server.add_record(login_record("r"), work)
    nested = call(vault, "trash", root=["Work"], nested=[["Work", "_trash"]], uid=record)
    assert nested["error"]["code"] == "DENIED"
    assert server.load()["placements"][: len(before)] == before


def test_purge_deletes_only_what_the_person_owns(server, vault):
    work = server.add_folder("Work")
    mine = server.add_record(login_record("mine"), work)
    theirs = server.add_record(login_record("theirs"), work, owner=False)
    assert call(vault, "purge", root=["Work"], uid=theirs)["error"]["code"] == "DENIED"
    assert call(vault, "purge", root=["Work"], uid=mine) == {"ok": None}
    assert list(server.load()["records"]) == [theirs]
    assert [r["uid"] for r in call(vault, "list", root=["Work"])["ok"]] == [theirs]


def test_a_purge_that_keeper_refuses_is_a_failure(server, vault, monkeypatch):
    work = server.add_folder("Work")
    uid = server.add_record(login_record("r"), work)
    server.change(purge_status="access_denied")
    assert call(vault, "purge", root=["Work"], uid=uid)["error"]["code"] == "DENIED"
    # Nor is a result that says nothing taken for a success.
    monkeypatch.setattr(server, "_command_record_update", lambda state, rq: {})
    assert call(vault, "purge", root=["Work"], uid=uid)["error"]["code"] == "BACKEND"
    assert list(server.load()["records"]) == [uid]


def test_the_published_package_needs_the_same_versions():
    root = Path(__file__).parents[2]
    pattern = r"^(?:dependencies|requires-python) = .*$"
    published, worker = (
        re.findall(pattern, path.read_text(encoding="utf-8"), re.MULTILINE)
        for path in (root / "pyproject.toml", root / "keeper-worker" / "pyproject.toml")
    )
    assert len(published) == 2
    assert sorted(published) == sorted(worker)
