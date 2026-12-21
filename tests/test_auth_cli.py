"""Tests for the `strix auth` CLI: subcommand routing and provider naming."""

from __future__ import annotations

from typing import Any

import pytest

from strix.config import codex, oauth, subscription
from strix.interface import auth_cli


def test_default_provider_is_chatgpt() -> None:
    assert auth_cli.DEFAULT_PROVIDER == "chatgpt"
    assert subscription.for_name(codex.PROVIDER) is subscription.CHATGPT
    assert subscription.for_name("claude") is subscription.CLAUDE


def test_unknown_subcommand_returns_usage_error() -> None:
    assert auth_cli.run_auth(["bogus"]) == 2


def test_help_returns_zero() -> None:
    assert auth_cli.run_auth(["--help"]) == 0


def test_status_not_signed_in() -> None:
    assert auth_cli.run_auth(["status"]) == 1


def test_login_rejects_unsupported_provider(monkeypatch: pytest.MonkeyPatch) -> None:
    def _should_not_run(*_args: Any, **_kwargs: Any) -> dict[str, Any]:
        msg = "OAuth flow must not start for an unsupported provider"
        raise AssertionError(msg)

    monkeypatch.setattr(auth_cli, "_run_oauth_flow", _should_not_run)
    assert auth_cli.run_auth(["login", "gemini"]) == 2


def _finish(code: str | None, state: str | None, *, require_state: bool) -> dict[str, Any]:
    return auth_cli._finish(
        subscription.CHATGPT.login,
        code,
        state,
        "verifier",
        "expected",
        codex.REDIRECT_URI,
        require_state=require_state,
    )


def test_finish_requires_state_on_loopback(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(codex, "exchange_code", lambda *_: {"ok": True})

    # Loopback (require_state=True): missing or mismatched state is rejected.
    with pytest.raises(oauth.OAuthError) as missing:
        _finish("code", None, require_state=True)
    assert missing.value.code == "state_mismatch"
    with pytest.raises(oauth.OAuthError) as mismatch:
        _finish("code", "wrong", require_state=True)
    assert mismatch.value.code == "state_mismatch"

    # Matching state proceeds to the exchange.
    assert _finish("code", "expected", require_state=True) == {"ok": True}


def test_finish_manual_paste_allows_absent_state(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(codex, "exchange_code", lambda *_: {"ok": True})
    # Manual paste (require_state=False): a bare code with no state is accepted,
    # but a present-and-wrong state is still rejected.
    assert _finish("code", None, require_state=False) == {"ok": True}
    with pytest.raises(oauth.OAuthError):
        _finish("code", "wrong", require_state=False)


def test_finish_rejects_missing_code() -> None:
    with pytest.raises(oauth.OAuthError) as exc:
        _finish(None, "expected", require_state=True)
    assert exc.value.code == "no_code"


def test_model_subcommand_removed() -> None:
    assert auth_cli.run_auth(["model", "gpt-5.5"]) == 2


@pytest.mark.parametrize(
    ("provider", "expected"),
    [
        ("chatgpt", subscription.CHATGPT),
        ("codex", subscription.CHATGPT),
        ("ChatGPT", subscription.CHATGPT),
        ("claude", subscription.CLAUDE),
        ("anthropic", subscription.CLAUDE),
        ("Claude", subscription.CLAUDE),
    ],
)
def test_login_accepts_provider_aliases(
    provider: str, expected: subscription.Subscription, monkeypatch: pytest.MonkeyPatch
) -> None:
    def _fake_flow(
        _console: Any, plan: subscription.Subscription, **_kwargs: Any
    ) -> dict[str, Any]:
        assert plan is expected
        return {
            "type": "oauth",
            "access": "a",
            "refresh": "r",
            "account_id": "acct",
            "expires_at": 0,
        }

    monkeypatch.setattr(auth_cli, "_run_oauth_flow", _fake_flow)

    assert auth_cli.run_auth(["login", provider]) == 0
    assert expected.is_authenticated()


def test_status_and_logout_cover_each_subscription() -> None:
    record = {"type": "oauth", "access": "a", "refresh": "r", "expires_at": 0}
    subscription.CLAUDE.save_record(record)
    subscription.CHATGPT.save_record({**record, "account_id": "acct"})
    assert auth_cli.run_auth(["status"]) == 0

    assert auth_cli.run_auth(["logout", "claude"]) == 0
    assert not subscription.CLAUDE.is_authenticated()
    assert subscription.CHATGPT.is_authenticated()

    assert auth_cli.run_auth(["logout"]) == 0
    assert auth_cli.run_auth(["status"]) == 1


def test_logout_rejects_unknown_provider() -> None:
    assert auth_cli.run_auth(["logout", "gemini"]) == 2
