"""Reads and writes typed records inside one vault.

A vault is a root folder without the root folders of any vaults `nested` in
it, all given as paths from the top. Every operation refuses other records.
Folders are followed by UID, never by splitting path strings.
"""

import json
import os
import time
from collections.abc import Iterator

from keepercommander import api, crypto, record_management, sync_down, utils, vault
from keepercommander.params import KeeperParams
from keepercommander.proto import record_pb2
from keepercommander.security_audit import attach_security_data
from keepercommander.subfolder import BaseFolderNode

from .errors import WorkerError

REFRESH_SECONDS = 300
TYPED_RECORD_VERSION = 3
# Where deleted records go, inside a vault's root. Also in the daemon.
TRASH = "_trash"
HIDDEN_TITLES = {"Commander Service Mode Config"}
# A root folder's path, and those of the vaults nested in it.
Paths = list[list[str]]
_SHARED = {BaseFolderNode.SharedFolderType, BaseFolderNode.SharedFolderFolderType}


class Vault:
    def __init__(self, params: KeeperParams) -> None:
        self.params = params
        self.synced_at: float | None = None

    def sync(self) -> None:
        self.synced_at = None
        sync_down.sync_down(self.params)
        self.synced_at = time.monotonic()

    def list_records(self, root: list[str], nested: Paths) -> list[dict]:
        self._refresh()
        records = []
        for folder, uid in self._records(root, nested):
            data = self._data(uid)
            records.append(
                {
                    "uid": uid,
                    "folder": folder,
                    "name": _text(data.get("title")),
                    "fields": _names_only(data.get("fields")),
                    "custom": _names_only(data.get("custom")),
                }
            )
        return records

    def get_record(self, root: list[str], nested: Paths, uid: str, fresh: bool = False) -> dict:
        if fresh:
            self.sync()
        else:
            self._refresh()
        self._check_inside(root, nested, uid)
        data = self._data(uid)
        return {
            "revision": self.params.record_cache[uid].get("revision", 0),
            "fields": data.get("fields") or [],
            "custom": data.get("custom") or [],
        }

    def create_record(
        self, root: list[str], nested: Paths, folder: list[str], name: str, record: dict
    ) -> str:
        """Creates a login record, and any missing folders."""
        path = [*root, *folder]
        _check_not_nested(path, nested)
        self.sync()
        parent = self._make_folders(path)
        if self._is_taken(parent, name):
            raise WorkerError("CONFLICT", "a record with this name already exists")
        typed = vault.TypedRecord()
        typed.load_record_data({"type": "login", **record})
        typed.title = name
        record_management.add_record_to_folder(self.params, typed, parent.uid)
        self._sync_after_write()
        return typed.record_uid

    def update_record(
        self,
        root: list[str],
        nested: Paths,
        uid: str,
        revision: int,
        fields: list[dict],
        custom: list[dict],
    ) -> None:
        """Replaces a record's `fields` and `custom`, and keeps all its other data.

        The record is written as raw JSON because Commander's own record class
        drops attributes that it doesn't know.
        """
        self._check_inside(root, nested, uid)
        if self._is_also_elsewhere(root, nested, uid):
            raise WorkerError("DENIED", "this record is also in a folder outside the vault")
        cached = self.params.record_cache[uid]
        if cached.get("revision", 0) != revision:
            raise WorkerError("CONFLICT", "the record was changed elsewhere")
        self._write(uid, revision, self._data(uid) | {"fields": fields, "custom": custom})

    def trash_record(self, root: list[str], nested: Paths, uid: str) -> str:
        """Moves a record to the vault's trash, and returns the name it has there."""
        self.sync()
        found = (folder for folder, other in self._records(root, nested) if other == uid)
        folder = next(found, None)
        if folder is None:
            raise WorkerError("NOT_FOUND", "no such record")
        places = [f for f, uids in self.params.subfolder_record_cache.items() if uid in uids]
        if len(places) != 1:
            raise WorkerError("DENIED", "this record is in more than one Keeper folder")
        source = self.params.folder_cache.get(places[0], self.params.root_folder)
        path = [*root, TRASH, *folder]
        _check_not_nested(path, nested)
        _check_same_sharing(source, self._root(root))
        target = self._make_folders(path)
        _check_same_sharing(source, target)
        name = _text(self._data(uid).get("title"))
        taken = self._is_taken(target, name)
        self._move(uid, source, target)
        self._sync_after_write()
        placed = self.params.subfolder_record_cache.get(target.uid, ())
        if self.synced_at is not None and uid not in placed:
            raise WorkerError("BACKEND", "Keeper did not move the record")
        if not taken:
            return name
        name = f"{name}~{uid}"
        try:
            revision = self.params.record_cache[uid].get("revision", 0)
            self._write(uid, revision, self._data(uid) | {"title": name})
        except Exception as e:
            message = "the record is in the trash, but has the same name as another one there"
            raise WorkerError("BACKEND", message) from e
        return name

    def purge_record(self, root: list[str], nested: Paths, uid: str) -> None:
        """Deletes a record permanently, for everyone it is shared with."""
        self.sync()
        self._check_inside(root, nested, uid)
        if self._is_also_elsewhere(root, nested, uid):
            raise WorkerError("DENIED", "this record is also in a folder outside the vault")
        owner = self.params.record_owner_cache.get(uid)
        if owner is None or not owner.owner:
            raise WorkerError("DENIED", "only its owner can delete this record permanently")
        rs = api.communicate(self.params, {"command": "record_update", "delete_records": [uid]})
        # Commander's own `delete_record` ignores these.
        for result in rs.get("delete_records") or []:
            if result.get("status") != "success":
                raise api.KeeperApiError(result.get("status"), "")
        self._sync_after_write()
        placed = any(uid in uids for uids in self.params.subfolder_record_cache.values())
        if self.synced_at is not None and placed:
            raise WorkerError("BACKEND", "Keeper did not delete the record")

    def _write(self, uid: str, revision: int, data: dict) -> None:
        cached = self.params.record_cache[uid]
        rq = record_pb2.RecordUpdate()
        rq.record_uid = utils.base64_url_decode(uid)
        rq.client_modified_time = utils.current_milli_time()
        rq.revision = revision
        rq.data = crypto.encrypt_aes_v2(
            api.get_record_data_json_bytes(data), cached["record_key_unencrypted"]
        )
        typed = vault.KeeperRecord.load(
            self.params, cached | {"data_unencrypted": json.dumps(data).encode()}
        )
        attach_security_data(self.params, typed, rq)
        batch = api.get_records_update_request(self.params)
        batch.records.append(rq)
        rs = api.communicate_rest(
            self.params, batch, "vault/records_update", rs_type=record_pb2.RecordsModifyResponse
        )
        for status in rs.records:
            if status.status != record_pb2.RS_SUCCESS:
                name = record_pb2.RecordModifyResult.Name(status.status)
                raise api.KeeperApiError(name, "")
        self._sync_after_write()

    def _move(self, uid: str, source: BaseFolderNode, target: BaseFolderNode) -> None:
        """Follows Commander's `mv`, for folders with the same sharing, which need no new key."""
        move = {"uid": uid, "type": "record", "cascade": False}
        if source.type == BaseFolderNode.RootFolderType:
            move["from_type"] = BaseFolderNode.UserFolderType
        else:
            move |= {"from_type": source.type, "from_uid": source.uid}
        rq = {"command": "move", "link": False, "move": [move]}
        api.communicate(self.params, rq | {"to_type": target.type, "to_uid": target.uid})

    def _is_taken(self, folder: BaseFolderNode, name: str) -> bool:
        uids = self.params.subfolder_record_cache.get(folder.uid or "", ())
        return any(self._is_visible(uid) and self._data(uid).get("title") == name for uid in uids)

    def _refresh(self) -> None:
        if self.synced_at is None or time.monotonic() - self.synced_at > REFRESH_SECONDS:
            self.sync()

    def _sync_after_write(self) -> None:
        # The write has succeeded, so a failure here must not be reported as
        # one. The next request syncs again.
        try:
            self.sync()
        except Exception:
            self.synced_at = None

    def _root(self, root: list[str]) -> BaseFolderNode:
        folder = self.params.root_folder
        for name in root:
            folder = self._child(folder, name)
            if folder is None:
                raise WorkerError("NOT_FOUND", "the vault's root folder does not exist in Keeper")
        return folder

    def _child(self, folder: BaseFolderNode, name: str) -> BaseFolderNode | None:
        nodes = (self.params.folder_cache.get(uid) for uid in folder.subfolders)
        matches = [node for node in nodes if node and node.name == name]
        if len(matches) > 1:
            raise WorkerError("AMBIGUOUS", "two Keeper folders have the same path")
        return matches[0] if matches else None

    def _records(self, root: list[str], nested: Paths) -> Iterator[tuple[list[str], str]]:
        """Every record of a vault, with its folder's path below the root."""
        for path, uid in self._walk(self._root(root), tuple(root), {tuple(p) for p in nested}):
            yield list(path[len(root) :]), uid

    def _walk(
        self, folder: BaseFolderNode, path: tuple[str, ...], skipped: set[tuple[str, ...]]
    ) -> Iterator[tuple[tuple[str, ...], str]]:
        if path in skipped:
            return
        for uid in sorted(self.params.subfolder_record_cache.get(folder.uid or "", ())):
            if self._is_visible(uid):
                yield path, uid
        for uid in folder.subfolders:
            child = self.params.folder_cache.get(uid)
            if child:
                yield from self._walk(child, (*path, child.name or uid), skipped)

    def _is_visible(self, uid: str) -> bool:
        cached = self.params.record_cache.get(uid)
        return (
            cached is not None
            and cached.get("version") == TYPED_RECORD_VERSION
            and "data_unencrypted" in cached
            and self._data(uid).get("title") not in HIDDEN_TITLES
        )

    def _check_inside(self, root: list[str], nested: Paths, uid: str) -> None:
        if not any(uid == found for _, found in self._records(root, nested)):
            raise WorkerError("NOT_FOUND", "no such record")

    def _is_also_elsewhere(self, root: list[str], nested: Paths, uid: str) -> bool:
        """Keeper can show one record in several folders."""
        inside = sum(found == uid for _, found in self._records(root, nested))
        return inside < sum(
            uid in records for records in self.params.subfolder_record_cache.values()
        )

    def _data(self, uid: str) -> dict:
        return json.loads(self.params.record_cache[uid]["data_unencrypted"])

    def _make_folders(self, path: list[str]) -> BaseFolderNode:
        folder = self.params.root_folder
        for name in path:
            child = self._child(folder, name)
            if child is None:
                uid = self._make_folder(folder, name)
                self.sync()
                child = self.params.folder_cache.get(uid)
                if child is None:
                    raise WorkerError("BACKEND", "Keeper did not return the new folder")
            folder = child
        return folder

    def _make_folder(self, parent: BaseFolderNode, name: str) -> str:
        """Follows Commander's `mkdir`, which can't take a name without parsing it as a path."""
        uid = api.generate_record_uid()
        folder_key = os.urandom(32)
        rq = {"command": "folder_add", "folder_uid": uid, "folder_type": "user_folder"}
        parent_key = self.params.data_key
        if parent.type in _SHARED:
            shared_uid = parent.shared_folder_uid
            rq |= {"folder_type": "shared_folder_folder", "shared_folder_uid": shared_uid}
            parent_key = self.params.shared_folder_cache[shared_uid][
                "shared_folder_key_unencrypted"
            ]
        if parent.type not in {BaseFolderNode.RootFolderType, BaseFolderNode.SharedFolderType}:
            rq["parent_uid"] = parent.uid
        data = json.dumps({"name": name}).encode()
        rq["key"] = utils.base64_url_encode(crypto.encrypt_aes_v1(folder_key, parent_key))
        rq["data"] = utils.base64_url_encode(crypto.encrypt_aes_v1(data, folder_key))
        api.communicate(self.params, rq)
        return uid


def _check_not_nested(path: list[str], nested: Paths) -> None:
    if any(path[: len(inner)] == inner for inner in nested):
        raise WorkerError("DENIED", "this folder belongs to another vault in the host config")


def _check_same_sharing(source: BaseFolderNode, target: BaseFolderNode) -> None:
    if _shared_folder(source) != _shared_folder(target):
        message = "moving this record to the trash would change who it is shared with"
        raise WorkerError("DENIED", message)


def _shared_folder(folder: BaseFolderNode) -> str | None:
    """The shared folder that a folder is, or is in."""
    if folder.type == BaseFolderNode.SharedFolderType:
        return folder.uid
    return folder.shared_folder_uid if folder.type in _SHARED else None


def _names_only(entries: list[dict] | None) -> list[dict]:
    """Puts a null in place of each value, so that empty fields can be told apart."""
    return [
        {
            "type": _text(e.get("type")),
            "label": _text(e.get("label")),
            "value": [None] if e.get("value") not in (None, []) else [],
        }
        for e in entries or []
    ]


def _text(value: object) -> str:
    return value if isinstance(value, str) else ""
