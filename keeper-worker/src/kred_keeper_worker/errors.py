"""Errors sent to the daemon. They never contain values or Commander's own text."""

from keepercommander.error import KeeperApiError

_API_CODES = {
    "session_token_expired": "AUTH_REQUIRED",
    "access_denied": "DENIED",
    "RS_ACCESS_DENIED": "DENIED",
    "out_of_sync": "CONFLICT",
    "RS_OUT_OF_SYNC": "CONFLICT",
}


class WorkerError(Exception):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def from_exception(e: Exception) -> WorkerError:
    if isinstance(e, WorkerError):
        return e
    if isinstance(e, KeeperApiError):
        code = _API_CODES.get(e.result_code, "BACKEND")
        return WorkerError(code, f"Keeper refused the request ({e.result_code})")
    return WorkerError("BACKEND", f"Keeper request failed ({type(e).__name__})")
