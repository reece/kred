"""A stand-in for Keeper's server, below Commander's own code.

It replaces only `rest_api.execute_rest`, the one function that all of
Commander's traffic passes through. Login, encryption, sync, and record code
are Commander's own. State is a JSON file, so it outlives each worker process.

It implements what this project believes Keeper does. It proves nothing about
the real server.
"""

import base64
import json
import os
import time
from pathlib import Path

import keyring.backend
from keepercommander import crypto, rest_api, utils
from keepercommander.proto import AccountSummary_pb2, SyncDown_pb2, record_pb2
from keepercommander.proto import APIRequest_pb2 as pb

EMAIL = "test@example.com"
PASSWORD = "correct horse"
ITERATIONS = 100_000  # the least Commander accepts


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def unb64(text: str) -> bytes:
    return base64.b64decode(text)


class FakeKeeper:
    def __init__(self, path: Path) -> None:
        self.path = path
        if not path.exists():
            salt = os.urandom(16)
            self._save(
                {
                    "data_key": b64(os.urandom(32)),
                    "salt": b64(salt),
                    "persistent_login": False,
                    "revision": 1,
                    "devices": {},
                    "sessions": [],
                    "records": {},
                    "folders": {},
                    "shared_folders": {},
                    "placements": [],
                    "removed": [],
                    "keychain": {},
                    "calls": [],
                }
            )

    def install(self) -> None:
        rest_api.execute_rest = self.execute_rest

    # State

    def load(self) -> dict:
        return json.loads(self.path.read_text())

    def _save(self, state: dict) -> None:
        self.path.write_text(json.dumps(state))

    def change(self, **values) -> None:
        self._save(self.load() | values)

    def expire_sessions(self) -> None:
        self.change(sessions=[])

    # Seeding, as another Keeper client would write

    def add_folder(self, name: str, parent: str | None = None) -> str:
        state = self.load()
        uid, key = utils.generate_uid(), os.urandom(32)
        self._put_folder(
            state,
            uid,
            parent,
            crypto.encrypt_aes_v1(key, unb64(state["data_key"])),
            crypto.encrypt_aes_v1(json.dumps({"name": name}).encode(), key),
        )
        self._save(state)
        return uid

    def add_shared_folder(self, name: str) -> str:
        state = self.load()
        uid, key = utils.generate_uid(), os.urandom(32)
        state["revision"] += 1
        state["shared_folders"][uid] = {
            "key": b64(crypto.encrypt_aes_v1(key, unb64(state["data_key"]))),
            "name": b64(crypto.encrypt_aes_v1(name.encode(), key)),
            "revision": state["revision"],
        }
        self._save(state)
        return uid

    def add_record(
        self, data: dict, folder: str | None = None, version: int = 3, owner: bool = True
    ) -> str:
        state = self.load()
        uid, key = utils.generate_uid(), os.urandom(32)
        encrypt = crypto.encrypt_aes_v2 if version >= 3 else crypto.encrypt_aes_v1
        self._put_record(
            state,
            uid,
            crypto.encrypt_aes_v2(key, unb64(state["data_key"])),
            encrypt(json.dumps(data).encode(), key),
            version,
        )
        state["records"][uid]["owner"] = owner
        state["placements"].append([folder, uid, state["revision"]])
        self._save(state)
        return uid

    def link(self, uid: str, folder: str) -> None:
        """Shows a record in one more folder."""
        state = self.load()
        state["placements"].append([folder, uid, state["revision"]])
        self._save(state)

    def edit_record(self, uid: str, data: dict) -> None:
        state = self.load()
        record = state["records"][uid]
        key = crypto.decrypt_aes_v2(unb64(record["key"]), unb64(state["data_key"]))
        self._put_record(
            state,
            uid,
            unb64(record["key"]),
            crypto.encrypt_aes_v2(json.dumps(data).encode(), key),
            record["version"],
        )
        self._save(state)

    def record_data(self, uid: str) -> dict:
        state = self.load()
        record = state["records"][uid]
        key = crypto.decrypt_aes_v2(unb64(record["key"]), unb64(state["data_key"]))
        return json.loads(crypto.decrypt_aes_v2(unb64(record["data"]), key))

    @staticmethod
    def _put_folder(state, uid, parent, key, data, shared_folder=None) -> None:
        state["revision"] += 1
        state["folders"][uid] = {
            "parent": parent,
            "key": b64(key),
            "data": b64(data),
            "shared_folder": shared_folder,
            "revision": state["revision"],
        }

    @staticmethod
    def _put_record(state, uid, key, data, version) -> None:
        state["revision"] += 1
        state["records"][uid] = {
            "key": b64(key),
            "data": b64(data),
            "version": version,
            "revision": state["revision"],
            "owner": state["records"].get(uid, {}).get("owner", True),
        }

    # Protocol

    def execute_rest(self, context, endpoint, payload, timeout=None):
        if self.load().get("hangs"):
            time.sleep(60)
        state = self.load()
        state["calls"].append(endpoint)
        handler = getattr(self, "_" + endpoint.replace("/", "_"))
        public = {
            "authentication/register_device",
            "authentication/start_login",
            "authentication/validate_auth_hash",
        }
        if endpoint == "vault/execute_v2_command":
            token = json.loads(payload.payload).get("session_token")
        else:
            token = utils.base64_url_encode(payload.encryptedSessionToken)
        if endpoint not in public and token not in state["sessions"]:
            expired = {"error": "session_token_expired", "message": "expired"}
            if endpoint == "vault/execute_v2_command":
                return json.dumps(
                    {"result": "fail", "result_code": expired["error"], "message": "expired"}
                ).encode()
            return expired
        rs = handler(state, payload.payload)
        self._save(state)
        if isinstance(rs, dict | bytes):
            return rs
        return rs.SerializeToString() if rs is not None else b""

    def _authentication_register_device(self, state, body):
        rq = pb.DeviceRegistrationRequest.FromString(body)
        token = os.urandom(32)
        state["devices"][b64(token)] = {
            "public_key": b64(rq.devicePublicKey),
            "clone_code": None,
            "data_key": None,
        }
        return pb.Device(encryptedDeviceToken=token)

    def _authentication_start_login(self, state, body):
        rq = pb.StartLoginRequest.FromString(body)
        token = b64(rq.encryptedDeviceToken)
        device = state["devices"].get(token)
        if device is None:
            return {"error": "device_not_registered", "message": "unknown device"}
        resumable = state["persistent_login"] and device["data_key"]
        if rq.cloneCode and resumable and b64(rq.cloneCode) == device["clone_code"]:
            return self._logged_in(
                state, device, unb64(device["data_key"]), pb.BY_DEVICE_PUBLIC_KEY
            )
        if rq.username not in ("", EMAIL):
            return {"error": "user_does_not_exist", "message": "no such user"}
        salt = pb.Salt(iterations=ITERATIONS, salt=unb64(state["salt"]), name="Master")
        return pb.LoginResponse(
            loginState=pb.REQUIRES_AUTH_HASH,
            encryptedLoginToken=rq.encryptedDeviceToken,
            salt=[salt],
        )

    def _authentication_validate_auth_hash(self, state, body):
        rq = pb.ValidateAuthHashRequest.FromString(body)
        salt = unb64(state["salt"])
        if rq.authResponse != crypto.derive_keyhash_v1(PASSWORD, salt, ITERATIONS):
            return {"error": "auth_failed", "message": "wrong password"}
        key = utils.create_encryption_params(PASSWORD, salt, ITERATIONS, unb64(state["data_key"]))
        device = state["devices"][b64(rq.encryptedLoginToken)]
        return self._logged_in(state, device, key, pb.BY_PASSWORD)

    @staticmethod
    def _logged_in(state, device, data_key, key_type):
        session, clone_code = os.urandom(32), os.urandom(16)
        state["sessions"].append(utils.base64_url_encode(session))
        device["clone_code"] = b64(clone_code)
        return pb.LoginResponse(
            loginState=pb.LOGGED_IN,
            accountUid=b"\1" * 16,
            primaryUsername=EMAIL,
            encryptedDataKey=data_key,
            encryptedDataKeyType=key_type,
            encryptedSessionToken=session,
            sessionTokenType=pb.NO_RESTRICTION,
            cloneCode=clone_code,
        )

    def _authentication_register_encrypted_data_key_for_device(self, state, body):
        rq = pb.RegisterDeviceDataKeyRequest.FromString(body)
        device = state["devices"][b64(rq.encryptedDeviceToken)]
        if device["data_key"]:
            return {"error": "device_data_key_exists", "message": "exists"}
        device["data_key"] = b64(rq.encryptedDeviceDataKey)
        return None

    def _login_account_summary(self, state, body):
        rs = AccountSummary_pb2.AccountSummaryElements()
        rs.settings.persistentLogin = state["persistent_login"]
        rs.settings.logoutTimer = 3600000
        rs.license.accountType = 0
        rs.license.productTypeName = "Personal"
        return rs

    def _vault_sync_down(self, state, body):
        rq = SyncDown_pb2.SyncDownRequest.FromString(body)
        since = int(rq.continuationToken or b"0")
        rs = SyncDown_pb2.SyncDownResponse(
            continuationToken=str(state["revision"]).encode(),
            cacheStatus=SyncDown_pb2.KEEP if since else SyncDown_pb2.CLEAR,
        )
        uid_bytes = utils.base64_url_decode
        for uid, sf in state["shared_folders"].items():
            if sf["revision"] > since:
                rs.sharedFolders.add(
                    sharedFolderUid=uid_bytes(uid),
                    revision=sf["revision"],
                    sharedFolderKey=unb64(sf["key"]),
                    keyType=record_pb2.ENCRYPTED_BY_DATA_KEY,
                    name=unb64(sf["name"]),
                    owner=EMAIL,
                )
                rs.userFolderSharedFolders.add(sharedFolderUid=uid_bytes(uid))
        for uid, folder in state["folders"].items():
            if folder["revision"] <= since:
                continue
            parent = uid_bytes(folder["parent"]) if folder["parent"] else b""
            if folder["shared_folder"]:
                rs.sharedFolderFolders.add(
                    sharedFolderUid=uid_bytes(folder["shared_folder"]),
                    folderUid=uid_bytes(uid),
                    parentUid=parent,
                    sharedFolderFolderKey=unb64(folder["key"]),
                    keyType=record_pb2.ENCRYPTED_BY_ROOT_KEY_CBC,
                    revision=folder["revision"],
                    data=unb64(folder["data"]),
                )
            else:
                rs.userFolders.add(
                    folderUid=uid_bytes(uid),
                    parentUid=parent,
                    userFolderKey=unb64(folder["key"]),
                    keyType=record_pb2.ENCRYPTED_BY_DATA_KEY,
                    revision=folder["revision"],
                    data=unb64(folder["data"]),
                )
        for uid, record in state["records"].items():
            if record["revision"] > since:
                rs.records.add(
                    recordUid=uid_bytes(uid),
                    revision=record["revision"],
                    version=record["version"],
                    data=unb64(record["data"]),
                )
                rs.recordMetaData.add(
                    recordUid=uid_bytes(uid),
                    owner=record["owner"],
                    recordKey=unb64(record["key"]),
                    recordKeyType=record_pb2.ENCRYPTED_BY_DATA_KEY_GCM,
                    canShare=True,
                    canEdit=True,
                )
        for folder, uid, revision in state["removed"]:
            if revision <= since:
                continue
            if uid not in state["records"]:
                rs.removedRecords.append(uid_bytes(uid))
            if folder in state["shared_folders"]:
                rs.removedSharedFolderFolderRecords.add(
                    sharedFolderUid=uid_bytes(folder), recordUid=uid_bytes(uid)
                )
            elif folder and state["folders"][folder]["shared_folder"]:
                rs.removedSharedFolderFolderRecords.add(
                    sharedFolderUid=uid_bytes(state["folders"][folder]["shared_folder"]),
                    folderUid=uid_bytes(folder),
                    recordUid=uid_bytes(uid),
                )
            else:
                rs.removedUserFolderRecords.add(
                    folderUid=uid_bytes(folder) if folder else b"", recordUid=uid_bytes(uid)
                )
        for folder, uid, revision in state["placements"]:
            if revision <= since:
                continue
            if folder in state["shared_folders"]:
                rs.sharedFolderFolderRecords.add(
                    sharedFolderUid=uid_bytes(folder), recordUid=uid_bytes(uid)
                )
            elif folder and state["folders"][folder]["shared_folder"]:
                rs.sharedFolderFolderRecords.add(
                    sharedFolderUid=uid_bytes(state["folders"][folder]["shared_folder"]),
                    folderUid=uid_bytes(folder),
                    recordUid=uid_bytes(uid),
                )
            else:
                rs.userFolderRecords.add(
                    folderUid=uid_bytes(folder) if folder else b"", recordUid=uid_bytes(uid)
                )
        return rs

    def _vault_get_record_types(self, state, body):
        return record_pb2.RecordTypesResponse()

    def _vault_records_add(self, state, body):
        rq = record_pb2.RecordsAddRequest.FromString(body)
        rs = record_pb2.RecordsModifyResponse()
        for r in rq.records:
            uid = utils.base64_url_encode(r.record_uid)
            self._put_record(state, uid, r.record_key, r.data, 3)
            folder = utils.base64_url_encode(r.folder_uid) if r.folder_uid else None
            state["placements"].append([folder, uid, state["revision"]])
            rs.records.add(record_uid=r.record_uid, status=record_pb2.RS_SUCCESS)
        rs.revision = state["revision"]
        return rs

    def _vault_records_update(self, state, body):
        rq = record_pb2.RecordsUpdateRequest.FromString(body)
        rs = record_pb2.RecordsModifyResponse()
        for r in rq.records:
            uid = utils.base64_url_encode(r.record_uid)
            record = state["records"][uid]
            status = record_pb2.RS_OUT_OF_SYNC
            if state.get("refuses_updates"):
                status = record_pb2.RS_ACCESS_DENIED
            elif r.revision == record["revision"]:
                self._put_record(state, uid, unb64(record["key"]), r.data, record["version"])
                status = record_pb2.RS_SUCCESS
            rs.records.add(record_uid=r.record_uid, status=status)
        rs.revision = state["revision"]
        return rs

    def _vault_execute_v2_command(self, state, body):
        rq = json.loads(body)
        rs = getattr(self, "_command_" + rq["command"])(state, rq)
        return json.dumps({"result": "success", "revision": state["revision"], **rs}).encode()

    def _command_move(self, state, rq):
        [move] = rq["move"]
        assert not rq["link"] and "transition_keys" not in rq
        kinds = {None: "user_folder"}
        kinds |= dict.fromkeys(state["shared_folders"], "shared_folder")
        for uid, folder in state["folders"].items():
            kinds[uid] = "shared_folder_folder" if folder["shared_folder"] else "user_folder"
        source, target = move.get("from_uid"), rq.get("to_uid")
        assert (kinds[source], kinds[target]) == (move["from_type"], rq["to_type"])
        self._remove(state, source, move["uid"])
        state["placements"].append([target, move["uid"], state["revision"]])
        return {}

    def _command_record_update(self, state, rq):
        [uid] = rq["delete_records"]
        status = state.get("purge_status", "success")
        if status == "success":
            for folder, other, _ in list(state["placements"]):
                if other == uid:
                    self._remove(state, folder, uid)
            del state["records"][uid]
        # The command as a whole succeeds even if a record is refused.
        return {"delete_records": [{"record_uid": uid, "status": status}]}

    @staticmethod
    def _remove(state, folder, uid) -> None:
        kept = [p for p in state["placements"] if p[:2] != [folder, uid]]
        assert len(kept) == len(state["placements"]) - 1
        state["revision"] += 1
        state["placements"] = kept
        state["removed"].append([folder, uid, state["revision"]])

    def _command_folder_add(self, state, rq):
        self._put_folder(
            state,
            rq["folder_uid"],
            rq.get("parent_uid"),
            utils.base64_url_decode(rq["key"]),
            utils.base64_url_decode(rq["data"]),
            rq.get("shared_folder_uid"),
        )
        return {}


class FakeKeychain(keyring.backend.KeyringBackend):
    """Keeps the OS keychain in the same state file."""

    priority = -1  # never chosen unless installed
    server: FakeKeeper

    def get_password(self, service, username):
        return self.server.load()["keychain"].get(f"{service}/{username}")

    def set_password(self, service, username, password):
        state = self.server.load()
        state["keychain"][f"{service}/{username}"] = password
        self.server._save(state)

    def delete_password(self, service, username):
        state = self.server.load()
        del state["keychain"][f"{service}/{username}"]
        self.server._save(state)


def install(path: Path) -> FakeKeeper:
    server = FakeKeeper(path)
    server.install()
    # Commander rejects backends whose name suggests a file or a test double.
    attributes = {"__module__": "os_keychain", "server": server, "priority": 10}
    backend = type("Keychain", (FakeKeychain,), attributes)
    keyring.set_keyring(backend())
    return server
