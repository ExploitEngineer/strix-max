"""Shared model-subscription OAuth plumbing: the token store, the cross-process
refresh guard, PKCE, the token endpoint call, and parsing a pasted redirect.

Each subscription (ChatGPT, Claude) keeps one record under its provider key in
``~/.strix/subscription-auth.json``, kept apart from cli-config.json so OAuth
tokens never land in the env-var config.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import secrets
import threading
import time
import urllib.parse
from pathlib import Path
from typing import TYPE_CHECKING, Any

import requests

from strix.utils.secret_files import write_secret_text


if TYPE_CHECKING:
    from collections.abc import Callable, Iterator


AUTH_PATH = Path.home() / ".strix" / "subscription-auth.json"

TOKEN_TIMEOUT = 30
_EXPIRY_SKEW_S = 300

_refresh_lock = threading.Lock()


class OAuthError(Exception):
    def __init__(self, code: str, message: str | None = None) -> None:
        self.code = code
        super().__init__(message or code)


def _read_store() -> dict[str, Any]:
    try:
        data = json.loads(AUTH_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return data if isinstance(data, dict) else {}


def read_record(provider: str) -> dict[str, Any] | None:
    """The provider's stored OAuth record, or None when absent or incomplete."""
    record = _read_store().get(provider)
    if not isinstance(record, dict) or record.get("type") != "oauth":
        return None
    if not (record.get("access") and record.get("refresh")):
        return None
    return record


def save_record(provider: str, record: dict[str, Any]) -> None:
    data = _read_store()
    data[provider] = record
    write_secret_text(AUTH_PATH, json.dumps(data, indent=2))


def delete_record(provider: str) -> None:
    data = _read_store()
    if provider not in data:
        return
    del data[provider]
    if data:
        write_secret_text(AUTH_PATH, json.dumps(data, indent=2))
        return
    with contextlib.suppress(OSError):
        AUTH_PATH.unlink()


@contextlib.contextmanager
def _refresh_guard() -> Iterator[None]:
    """Serialize token refresh within (lock) and across (flock) Strix processes,
    so concurrent runs can't both spend a single-use refresh token."""
    with _refresh_lock:
        try:
            import fcntl

            lock_path = AUTH_PATH.with_suffix(".lock")
            lock_path.parent.mkdir(parents=True, exist_ok=True)
            handle = lock_path.open("w")
        except (ImportError, OSError):
            yield
            return
        try:
            with contextlib.suppress(OSError):
                fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
            yield
        finally:
            with contextlib.suppress(OSError):
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
            handle.close()


def near_expiry(record: dict[str, Any]) -> bool:
    expires_at = record.get("expires_at")
    if not isinstance(expires_at, int | float):
        return True
    return expires_at - _EXPIRY_SKEW_S <= time.time()


def valid_record(
    read: Callable[[], dict[str, Any] | None],
    refresh: Callable[[str], dict[str, Any]],
    save: Callable[[dict[str, Any]], None],
    login_command: str,
) -> dict[str, Any]:
    """The stored record, refreshed under the cross-process guard if near expiry."""
    record = read()
    if record is None:
        raise OAuthError("not_authenticated", f"not signed in; run: {login_command}")
    if not near_expiry(record):
        return record
    with _refresh_guard():
        record = read()
        if record is None:
            raise OAuthError("not_authenticated", f"not signed in; run: {login_command}")
        if not near_expiry(record):
            return record
        try:
            refreshed = refresh(record["refresh"])
        except OAuthError:
            # A peer process may have already spent this single-use refresh token.
            latest = read()
            if latest and latest["refresh"] != record["refresh"] and not near_expiry(latest):
                return latest
            raise
        save(refreshed)
        return refreshed


def post_token(url: str, **body: Any) -> dict[str, Any]:
    """POST to a token endpoint (``data=`` form or ``json=`` body) and return the
    parsed JSON object."""
    detail = ""
    try:
        with requests.post(
            url,
            headers={"Accept": "application/json"},
            timeout=TOKEN_TIMEOUT,
            **body,
        ) as response:
            status_code = response.status_code
            content = response.content
            if status_code >= 400:
                detail = response.text[:300]
    except requests.RequestException as exc:
        raise OAuthError("unavailable", str(exc)) from exc
    if status_code >= 400:
        raise OAuthError("token_http_error", f"HTTP {status_code}: {detail}")
    data = json.loads(content or b"{}")
    if not isinstance(data, dict):
        raise OAuthError("bad_response", "token endpoint returned non-object")
    return data


def record_from_token_response(
    provider: str, data: dict[str, Any], refresh_fallback: str | None = None
) -> dict[str, Any]:
    """A store record from a token response. A refresh response may omit
    ``refresh_token`` when it isn't rotated; the old one is kept then."""
    access = data.get("access_token")
    refresh = data.get("refresh_token") or refresh_fallback
    expires_in = data.get("expires_in")
    if not isinstance(access, str) or not access:
        raise OAuthError("bad_response", "token response missing access_token")
    if not isinstance(refresh, str) or not refresh:
        raise OAuthError("bad_response", "token response missing refresh_token")
    ttl = expires_in if isinstance(expires_in, int | float) else 3600
    return {
        "type": "oauth",
        "provider": provider,
        "access": access,
        "refresh": refresh,
        "expires_at": time.time() + ttl,
    }


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def generate_pkce() -> tuple[str, str]:
    verifier = _b64url(secrets.token_bytes(64))
    challenge = _b64url(hashlib.sha256(verifier.encode("ascii")).digest())
    return verifier, challenge


def create_state() -> str:
    return secrets.token_hex(16)


def parse_redirect_input(value: str) -> tuple[str | None, str | None]:
    """Extract ``(code, state)`` from a pasted redirect URL, ``code#state``,
    query string, or bare code."""
    value = (value or "").strip()
    if not value:
        return None, None
    with contextlib.suppress(ValueError):
        parsed = urllib.parse.urlparse(value)
        if parsed.scheme and parsed.query:
            query = urllib.parse.parse_qs(parsed.query)
            return first_param(query, "code"), first_param(query, "state")
    if "#" in value:
        code, _, state = value.partition("#")
        return code or None, state or None
    if "code=" in value:
        query = urllib.parse.parse_qs(value)
        return first_param(query, "code"), first_param(query, "state")
    return value, None


def first_param(query: dict[str, list[str]], key: str) -> str | None:
    values = query.get(key)
    return values[0] if values else None
