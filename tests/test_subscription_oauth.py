"""Tests for the OAuth plumbing shared by the model subscriptions."""

from __future__ import annotations

import base64
import hashlib
from unittest import mock

import pytest
import requests

from strix.config import oauth, subscription


def test_pkce_challenge_matches_verifier_and_is_unpadded() -> None:
    verifier, challenge = oauth.generate_pkce()
    expected = (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    )
    assert challenge == expected
    assert "=" not in verifier
    assert "=" not in challenge


def test_post_token_returns_parsed_body() -> None:
    resp = mock.MagicMock()
    resp.status_code = 200
    resp.content = b'{"access_token": "tok"}'
    resp.__enter__.return_value = resp

    with mock.patch.object(requests, "post", return_value=resp) as post:
        data = oauth.post_token("https://example.test/token", json={"grant_type": "x"})

    assert data == {"access_token": "tok"}
    assert post.call_args.kwargs["timeout"] == oauth.TOKEN_TIMEOUT
    assert post.call_args.kwargs["json"] == {"grant_type": "x"}


def test_post_token_raises_on_http_error() -> None:
    resp = mock.MagicMock()
    resp.status_code = 400
    resp.text = "invalid_grant"
    resp.__enter__.return_value = resp

    with (
        mock.patch.object(requests, "post", return_value=resp),
        pytest.raises(oauth.OAuthError) as exc,
    ):
        oauth.post_token("https://example.test/token", data={})
    assert exc.value.code == "token_http_error"
    assert "invalid_grant" in str(exc.value)


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("http://localhost:1455/auth/callback?code=AAA&state=BBB", ("AAA", "BBB")),
        ("AAA#BBB", ("AAA", "BBB")),
        ("code=AAA&state=BBB", ("AAA", "BBB")),
        ("AAA", ("AAA", None)),
        ("", (None, None)),
    ],
)
def test_parse_redirect_input(value: str, expected: tuple[str | None, str | None]) -> None:
    assert oauth.parse_redirect_input(value) == expected


def test_records_are_kept_per_provider() -> None:
    oauth.save_record("claude", {"type": "oauth", "access": "a1", "refresh": "r1"})
    oauth.save_record("codex", {"type": "oauth", "access": "a2", "refresh": "r2"})

    oauth.delete_record("claude")

    assert oauth.read_record("claude") is None
    record = oauth.read_record("codex")
    assert record is not None
    assert record["access"] == "a2"


@pytest.mark.parametrize(
    ("model", "expected"),
    [
        ("chatgpt/gpt-5.4", subscription.CHATGPT),
        ("claude/claude-opus-5-5", subscription.CLAUDE),
        ("anthropic/claude-opus-5-5", None),  # metered API key
        ("openai/gpt-5.4", None),
        ("claude-opus-5-5", None),
        (None, None),
    ],
)
def test_subscription_for_model(
    model: str | None, expected: subscription.Subscription | None
) -> None:
    assert subscription.for_model(model) is expected
    assert subscription.auth_mode(model) == ("subscription" if expected else "api_key")
