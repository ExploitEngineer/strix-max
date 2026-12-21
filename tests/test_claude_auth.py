"""Tests for Claude (Pro/Max) subscription auth and its request shape."""

from __future__ import annotations

import json
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import TYPE_CHECKING, Any

import pytest
from agents.models.interface import ModelTracing

from strix.config import claude, oauth
from strix.config.models import StrixProvider
from strix.core.inputs import make_model_settings


if TYPE_CHECKING:
    from collections.abc import Iterator


def _record(access: str, refresh: str, expires_in: float) -> dict[str, Any]:
    return {
        "type": "oauth",
        "provider": claude.PROVIDER,
        "access": access,
        "refresh": refresh,
        "expires_at": time.time() + expires_in,
    }


def test_authorize_url_carries_pkce_client_and_redirect() -> None:
    url = claude.build_authorize_url("chal", "st8", claude.MANUAL_REDIRECT_URI)
    assert url.startswith(claude.AUTHORIZE_URL + "?")
    query = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
    assert query["code"] == ["true"]
    assert query["client_id"] == [claude.CLIENT_ID]
    assert query["response_type"] == ["code"]
    assert query["redirect_uri"] == [claude.MANUAL_REDIRECT_URI]
    assert query["scope"] == [claude.SCOPE]
    assert query["code_challenge"] == ["chal"]
    assert query["code_challenge_method"] == ["S256"]
    assert query["state"] == ["st8"]


def test_exchange_code_posts_json_and_stores_tokens(monkeypatch: pytest.MonkeyPatch) -> None:
    sent: dict[str, Any] = {}

    def _fake_post(url: str, **body: Any) -> dict[str, Any]:
        sent.update(url=url, **body)
        return {"access_token": "sk-ant-oat01-a", "refresh_token": "r1", "expires_in": 3600}

    monkeypatch.setattr(oauth, "post_token", _fake_post)
    record = claude.exchange_code("code", "verifier", "st8", "http://localhost:53692/callback")

    assert sent["url"] == claude.TOKEN_URL
    assert sent["json"] == {
        "grant_type": "authorization_code",
        "client_id": claude.CLIENT_ID,
        "code": "code",
        "state": "st8",
        "redirect_uri": "http://localhost:53692/callback",
        "code_verifier": "verifier",
    }
    assert record["access"] == "sk-ant-oat01-a"
    assert record["refresh"] == "r1"
    assert record["expires_at"] > time.time() + 3500


def test_get_valid_token_returns_stored_when_fresh(monkeypatch: pytest.MonkeyPatch) -> None:
    def _boom(*_args: Any, **_kwargs: Any) -> dict[str, Any]:
        msg = "should not refresh a fresh token"
        raise AssertionError(msg)

    monkeypatch.setattr(oauth, "post_token", _boom)
    claude.save_record(_record("sk-ant-oat01-fresh", "r1", 3600))
    assert claude.get_valid_token() == "sk-ant-oat01-fresh"


def test_get_valid_token_refreshes_and_keeps_unrotated_refresh_token(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _fake_post(_url: str, **body: Any) -> dict[str, Any]:
        assert body["json"] == {
            "grant_type": "refresh_token",
            "client_id": claude.CLIENT_ID,
            "refresh_token": "r1",
        }
        return {"access_token": "sk-ant-oat01-new", "expires_in": 3600}

    monkeypatch.setattr(oauth, "post_token", _fake_post)
    claude.save_record(_record("sk-ant-oat01-stale", "r1", -10))

    assert claude.get_valid_token() == "sk-ant-oat01-new"
    record = claude.read_record()
    assert record is not None
    assert record["access"] == "sk-ant-oat01-new"
    assert record["refresh"] == "r1"


def test_get_valid_token_raises_when_not_signed_in() -> None:
    with pytest.raises(oauth.OAuthError) as exc:
        claude.get_valid_token()
    assert exc.value.code == "not_authenticated"
    assert claude.LOGIN_COMMAND in str(exc.value)


@pytest.mark.parametrize(
    ("model", "expected"),
    [
        ("claude/claude-opus-5-5", "claude-opus-5-5"),
        ("Claude/claude-sonnet-5-5", "claude-sonnet-5-5"),
        ("  claude/claude-haiku-5-5  ", "claude-haiku-5-5"),
        ("anthropic/claude-opus-5-5", None),  # metered API path
        ("claude-opus-5-5", None),
        ("claude/", None),
        (None, None),
    ],
)
def test_subscription_model(model: str | None, expected: str | None) -> None:
    assert claude.subscription_model(model) == expected


@pytest.fixture
def anthropic_server(monkeypatch: pytest.MonkeyPatch) -> Iterator[list[dict[str, Any]]]:
    """A local Messages API that records each request and answers "ok"."""
    requests: list[dict[str, Any]] = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args: Any) -> None:
            pass

        def do_POST(self) -> None:
            length = int(self.headers.get("content-length", 0))
            requests.append(
                {
                    "headers": {k.lower(): v for k, v in self.headers.items()},
                    "body": json.loads(self.rfile.read(length)),
                }
            )
            reply = json.dumps(
                {
                    "id": "msg_1",
                    "type": "message",
                    "role": "assistant",
                    "model": "claude-opus-5-5",
                    "content": [{"type": "text", "text": "ok"}],
                    "stop_reason": "end_turn",
                    "stop_sequence": None,
                    "usage": {"input_tokens": 3, "output_tokens": 1},
                }
            ).encode()
            self.send_response(200)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(reply)))
            self.end_headers()
            self.wfile.write(reply)

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setenv("ANTHROPIC_API_BASE", f"http://127.0.0.1:{server.server_address[1]}")
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    yield requests
    server.shutdown()
    server.server_close()


async def test_requests_carry_oauth_token_and_claude_code_identity(
    anthropic_server: list[dict[str, Any]],
) -> None:
    claude.save_record(_record("sk-ant-oat01-live", "r1", 3600))
    model_name = "claude/claude-opus-5-5"
    model = StrixProvider().get_model(model_name)

    response = await model.get_response(
        "Strix rules<cache_point>Scan scope",
        "hello",
        make_model_settings(None, model_name=model_name),
        [],
        None,
        [],
        ModelTracing.DISABLED,
        previous_response_id=None,
        conversation_id=None,
        prompt=None,
    )

    assert response.output[0].content[0].text == "ok"  # type: ignore[union-attr]
    [request] = anthropic_server
    headers, body = request["headers"], request["body"]
    assert headers["authorization"] == "Bearer sk-ant-oat01-live"
    assert "x-api-key" not in headers
    assert set(headers["anthropic-beta"].split(",")) >= {
        "claude-code-20250219",
        "oauth-2025-04-20",
    }
    assert headers["user-agent"] == f"claude-cli/{claude.CLAUDE_CODE_VERSION}"
    assert headers["x-app"] == "cli"
    assert body["model"] == "claude-opus-5-5"
    assert [block["text"] for block in body["system"]] == [
        claude.SYSTEM_IDENTITY,
        "Strix rules",
        "Scan scope",
    ]
