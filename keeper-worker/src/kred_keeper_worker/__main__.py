"""Entry point: log in at the terminal, detach, then serve the daemon.

Run as `python -I -m kred_keeper_worker FD`, where FD is one end of a socket
pair. Messages are JSON with a 4-byte big-endian length. With `check` instead of
FD, it only tests that it is installed.
"""

import ctypes
import json
import logging
import os
import resource
import select
import socket
import struct
import sys
import threading

from keepercommander.error import KeeperApiError

from . import session
from .errors import WorkerError, from_exception
from .vault import Vault

PR_SET_DUMPABLE = 4


def main() -> int:
    if sys.argv[1] == "check":  # everything needed was imported
        return 0
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    if sys.platform == "linux":
        ctypes.CDLL(None).prctl(PR_SET_DUMPABLE, 0, 0, 0, 0)
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    # Commander sometimes logs through libraries whose INFO output is noise here.
    logging.getLogger("urllib3").setLevel(logging.WARNING)
    sock = socket.socket(fileno=int(sys.argv[1]))
    try:
        vault = Vault(session.login())
        vault.sync()
    except (KeyboardInterrupt, EOFError):
        _send(sock, _failure(WorkerError("AUTH_REQUIRED", "the Keeper login was cancelled")))
        return 1
    except Exception as e:
        # The person is at the terminal, and no vault data is in Commander's login messages.
        print(f"Keeper login failed: {e}", file=sys.stderr)
        _send(sock, _failure(from_exception(e)))
        return 1
    _detach()
    vault.params.batch_mode = True  # no progress output
    # Otherwise Commander sleeps for minutes and tries again.
    vault.params.rest_context.fail_on_throttle = True
    threading.Thread(target=_exit_when_closed, args=(sock,), daemon=True).start()
    _send(sock, {"ok": None})
    while (request := _receive(sock)) is not None:
        _send(sock, handle(vault, request))
    return 0


def handle(vault: Vault, request: dict) -> dict:
    op = {
        "sync": vault.sync,
        "list": vault.list_records,
        "get": vault.get_record,
        "create": vault.create_record,
        "update": vault.update_record,
        "trash": vault.trash_record,
        "purge": vault.purge_record,
    }[request.pop("op")]
    try:
        try:
            return {"ok": op(**request)}
        except KeeperApiError as e:
            if e.result_code != "session_token_expired":
                raise
            session.resume(vault.params)
            return {"ok": op(**request)}
    except Exception as e:
        return _failure(from_exception(e))


def _failure(e: WorkerError) -> dict:
    return {"error": {"code": e.code, "message": e.message}}


def _detach() -> None:
    """Leaves the terminal, so that closing it doesn't end the worker."""
    logging.disable(logging.CRITICAL)
    os.setsid()
    null = os.open(os.devnull, os.O_RDWR)
    for fd in (0, 1, 2):
        os.dup2(null, fd)
    if null > 2:
        os.close(null)


def _exit_when_closed(sock: socket.socket) -> None:
    """Ends the process as soon as the daemon is gone, even during a request."""
    poll = select.poll()
    poll.register(sock, select.POLLRDHUP)
    poll.poll()
    os._exit(0)


def _send(sock: socket.socket, message: dict) -> None:
    body = json.dumps(message).encode()
    sock.sendall(struct.pack(">I", len(body)) + body)


def _receive(sock: socket.socket) -> dict | None:
    header = _receive_exactly(sock, 4)
    if header is None:
        return None
    body = _receive_exactly(sock, struct.unpack(">I", header)[0])
    return None if body is None else json.loads(body)


def _receive_exactly(sock: socket.socket, size: int) -> bytes | None:
    data = b""
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            return None
        data += chunk
    return data


if __name__ == "__main__":
    sys.exit(main())
