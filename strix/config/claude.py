"""Claude (Pro/Max) subscription auth: OAuth login, token refresh, and the
request shape Anthropic requires for subscription inference.

Mirrors Claude Code: OAuth 2.0 + PKCE against ``claude.ai``, tokens from
``platform.claude.com``. The access token (``sk-ant-oat…``) goes to the Messages
API as a ``Bearer`` token, with Claude Code's beta flags, client headers and
leading system prompt; Anthropic rejects subscription requests without them.
Using a Claude subscription outside Anthropic's own products is not officially
supported by Anthropic; the user chooses this path knowingly. The OAuth
constants are Claude Code's own values (the endpoint only accepts that client).
"""

from __future__ import annotations

import urllib.parse
from typing import Any

from strix.config import oauth


PROVIDER = "claude"

CLIENT_ID = "9d1c250a-e61b-44d9-88ed-5944d1962f5e"
AUTHORIZE_URL = "https://claude.ai/oauth/authorize"
TOKEN_URL = "https://platform.claude.com/v1/oauth/token"  # noqa: S105  # nosec B105 - URL, not a secret
# Preferred so the port can be forwarded over SSH or into a container; Anthropic
# accepts any loopback port, so login falls back to a free one when it's taken.
CALLBACK_PORT = 53692
CALLBACK_PATH = "/callback"
# Headless login: Anthropic's page shows ``code#state`` for the user to paste.
MANUAL_REDIRECT_URI = "https://platform.claude.com/oauth/code/callback"
SCOPE = (
    "org:create_api_key user:profile user:inference user:sessions:claude_code "
    "user:mcp_servers user:file_upload"
)

CLAUDE_CODE_VERSION = "2.1.322"
SYSTEM_IDENTITY = "You are Claude Code, Anthropic's official CLI for Claude."
# "User-Agent" in this casing replaces the agents SDK's default header of that name.
REQUEST_HEADERS = {
    "anthropic-beta": "claude-code-20250219,oauth-2025-04-20",
    "User-Agent": f"claude-cli/{CLAUDE_CODE_VERSION}",
    "x-app": "cli",
}

LOGIN_COMMAND = "strix auth login claude"


def read_record() -> dict[str, Any] | None:
    return oauth.read_record(PROVIDER)


def is_authenticated() -> bool:
    return read_record() is not None


def save_record(record: dict[str, Any]) -> None:
    oauth.save_record(PROVIDER, record)


def logout() -> None:
    oauth.delete_record(PROVIDER)


def loopback_redirect_uri(port: int) -> str:
    return f"http://localhost:{port}{CALLBACK_PATH}"


def build_authorize_url(challenge: str, state: str, redirect_uri: str) -> str:
    params = {
        "code": "true",
        "client_id": CLIENT_ID,
        "response_type": "code",
        "redirect_uri": redirect_uri,
        "scope": SCOPE,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "state": state,
    }
    return f"{AUTHORIZE_URL}?{urllib.parse.urlencode(params)}"


def exchange_code(code: str, verifier: str, state: str, redirect_uri: str) -> dict[str, Any]:
    data = oauth.post_token(
        TOKEN_URL,
        json={
            "grant_type": "authorization_code",
            "client_id": CLIENT_ID,
            "code": code,
            "state": state,
            "redirect_uri": redirect_uri,
            "code_verifier": verifier,
        },
    )
    return oauth.record_from_token_response(PROVIDER, data)


def refresh_tokens(refresh_token: str) -> dict[str, Any]:
    data = oauth.post_token(
        TOKEN_URL,
        json={
            "grant_type": "refresh_token",
            "client_id": CLIENT_ID,
            "refresh_token": refresh_token,
        },
    )
    return oauth.record_from_token_response(PROVIDER, data, refresh_fallback=refresh_token)


def get_valid_token() -> str:
    """The access token, refreshed under the cross-process guard if near expiry."""
    record = oauth.valid_record(read_record, refresh_tokens, save_record, LOGIN_COMMAND)
    access: str = record["access"]
    return access


SUBSCRIPTION_PREFIX = "claude/"


def subscription_model(model_name: str | None) -> str | None:
    """The Anthropic model id behind a ``claude/<model>`` STRIX_LLM, or None."""
    name = (model_name or "").strip()
    if not name.lower().startswith(SUBSCRIPTION_PREFIX):
        return None
    return name[len(SUBSCRIPTION_PREFIX) :] or None
