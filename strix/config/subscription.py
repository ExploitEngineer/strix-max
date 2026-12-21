"""Model subscriptions: the STRIX_LLM prefixes that run on a signed-in plan
instead of a metered API key, and how ``strix auth login`` signs in to each."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Literal

from strix.config import claude, codex


if TYPE_CHECKING:
    from collections.abc import Callable


AuthMode = Literal["subscription", "api_key"]


@dataclass(frozen=True)
class LoginFlow:
    """One provider's OAuth + PKCE browser sign-in."""

    # Loopback ports to try in order; 0 picks a free one.
    callback_ports: tuple[int, ...]
    callback_path: str
    redirect_uri: Callable[[int], str]
    # Where ``--manual`` sends the browser; None reuses the loopback URI and the
    # user pastes the address it fails to load.
    manual_redirect_uri: str | None
    authorize_url: Callable[[str, str, str], str]  # (challenge, state, redirect_uri)
    exchange_code: Callable[[str, str, str, str], dict[str, Any]]  # (code, verifier, state, uri)


@dataclass(frozen=True)
class Subscription:
    # First name is the ``strix auth login`` name and the STRIX_LLM prefix.
    names: tuple[str, ...]
    label: str
    plan: str
    example_model: str
    model: Callable[[str | None], str | None]
    read_record: Callable[[], dict[str, Any] | None]
    save_record: Callable[[dict[str, Any]], None]
    logout: Callable[[], None]
    login: LoginFlow

    @property
    def name(self) -> str:
        return self.names[0]

    @property
    def login_command(self) -> str:
        return f"strix auth login {self.name}"

    def is_authenticated(self) -> bool:
        return self.read_record() is not None


CHATGPT = Subscription(
    names=("chatgpt", codex.PROVIDER),
    label="ChatGPT",
    plan="ChatGPT Plus/Pro",
    example_model="chatgpt/gpt-5.4",
    model=codex.subscription_model,
    read_record=codex.read_record,
    save_record=codex.save_record,
    logout=codex.logout,
    login=LoginFlow(
        callback_ports=(codex.CALLBACK_PORT,),
        callback_path=codex.CALLBACK_PATH,
        redirect_uri=lambda _port: codex.REDIRECT_URI,
        manual_redirect_uri=None,
        authorize_url=lambda challenge, state, _uri: codex.build_authorize_url(challenge, state),
        exchange_code=lambda code, verifier, _state, _uri: codex.exchange_code(code, verifier),
    ),
)

CLAUDE = Subscription(
    names=("claude", "anthropic"),
    label="Claude",
    plan="Claude Pro/Max",
    example_model="claude/claude-opus-5-5",
    model=claude.subscription_model,
    read_record=claude.read_record,
    save_record=claude.save_record,
    logout=claude.logout,
    login=LoginFlow(
        callback_ports=(claude.CALLBACK_PORT, 0),
        callback_path=claude.CALLBACK_PATH,
        redirect_uri=claude.loopback_redirect_uri,
        manual_redirect_uri=claude.MANUAL_REDIRECT_URI,
        authorize_url=claude.build_authorize_url,
        exchange_code=claude.exchange_code,
    ),
)

ALL = (CHATGPT, CLAUDE)


def for_model(model_name: str | None) -> Subscription | None:
    """The subscription a STRIX_LLM runs on, or None for a metered API key."""
    return next((sub for sub in ALL if sub.model(model_name)), None)


def for_name(name: str) -> Subscription | None:
    """The subscription ``strix auth login <name>`` means, or None."""
    lowered = name.lower()
    return next((sub for sub in ALL if lowered in sub.names), None)


def auth_mode(model_name: str | None) -> AuthMode:
    return "subscription" if for_model(model_name) else "api_key"
