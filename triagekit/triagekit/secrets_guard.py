"""Keeps the API key out of output. The key only lives in an environment variable."""

import os

from . import config


class MissingKeyError(Exception):
    """The API key environment variable is not set."""


def get_api_key(environ=None):
    """Return the key, or stop with a clear message when it is missing."""
    environ = os.environ if environ is None else environ
    key = (environ.get(config.API_KEY_ENV_VAR) or "").strip()
    if not key:
        raise MissingKeyError(
            f"environment variable {config.API_KEY_ENV_VAR} is not set. "
            "Set it in this terminal session only (PowerShell: "
            f"$env:{config.API_KEY_ENV_VAR}=\"<your key>\"; Linux/macOS: "
            f"export {config.API_KEY_ENV_VAR}=<your key>) or use --offline."
        )
    return key


def mask_key(key):
    """Show only the last four characters of a key."""
    if not key:
        return "****"
    return "****" + key[-4:] if len(key) > 4 else "****"
