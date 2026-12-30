"""Keeper login. Credentials are kept in the OS keychain and nowhere else."""

import sys

from keepercommander import api, loginv3
from keepercommander.auth import login_steps
from keepercommander.config_storage import loader
from keepercommander.params import KeeperParams

from .errors import WorkerError

# kred's own keychain entry, so its login is separate from the `keeper` CLI's.
KEYCHAIN_URL = "os-keychain://kred"


class _NoPrompts(login_steps.LoginUi):
    """Fails any login step that would need a person."""

    def _refuse(self, step):
        raise WorkerError("AUTH_REQUIRED", "the Keeper session expired")

    on_device_approval = _refuse
    on_two_factor = _refuse
    on_password = _refuse
    on_sso_redirect = _refuse
    on_sso_data_key = _refuse


def login() -> KeeperParams:
    """Resumes kred's own login, or asks for what Keeper needs at the terminal."""
    if not loader.is_os_keychain_available():
        raise WorkerError("BACKEND", "no OS keychain is available to hold the Keeper login")
    # With no config filename, Commander has no file to fall back to if the
    # keychain fails, so it can't write credentials in plain text.
    params = KeeperParams(config_filename="", config={"config_storage": KEYCHAIN_URL})
    loader.load_config_properties(params)
    if not params.server:
        params.server = "keepersecurity.com"
    if not params.user:
        params.user = input("Keeper email: ").strip()
        if not params.user:
            raise WorkerError("USAGE", "a Keeper email is needed to log in")
    api.login(params)
    _check_logged_in(params)
    if (params.settings or {}).get("persistent_login"):
        # Lets this device resume without a password. The setting itself
        # belongs to the owner's account, so kred never changes it.
        loginv3.LoginV3API.register_encrypted_data_key_for_device(params)
    else:
        print(
            "Persistent login is off in Keeper, so kred will ask for your password at each login.",
            file=sys.stderr,
        )
    return params


def resume(params: KeeperParams) -> None:
    """Renews an expired session without prompting, or fails with AUTH_REQUIRED."""
    params.session_token = None
    api.login(params, login_ui=_NoPrompts())
    _check_logged_in(params)


def _check_logged_in(params: KeeperParams) -> None:
    if not (params.session_token and params.data_key):
        raise WorkerError("AUTH_REQUIRED", "the Keeper login was not completed")
    if params.config.get("config_storage") != KEYCHAIN_URL:
        raise WorkerError("BACKEND", "the OS keychain refused to store the Keeper login")
