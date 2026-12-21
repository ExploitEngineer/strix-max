"""`strix auth` — model-subscription sign-in (login / status / logout).

Signing in only stores OAuth tokens (``~/.strix/subscription-auth.json``); model
selection stays with ``STRIX_LLM``. A ``chatgpt/<model>`` STRIX_LLM runs on a
ChatGPT subscription, a ``claude/<model>`` one on a Claude subscription.
"""

from __future__ import annotations

import argparse
import base64
import html
import logging
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import parse_qs, urlparse

from rich.console import Console
from rich.panel import Panel
from rich.text import Text

from strix.config import load_settings, oauth, subscription


if TYPE_CHECKING:
    from collections.abc import Callable

    from strix.config.subscription import LoginFlow, Subscription


logger = logging.getLogger(__name__)

_CALLBACK_TIMEOUT_S = 300

# Sign-in without a provider argument, kept from when ChatGPT was the only one.
DEFAULT_PROVIDER = subscription.CHATGPT.name

_NAMES = "|".join(sub.name for sub in subscription.ALL)
_USAGE = (
    f"Usage:\n  strix auth login {{{_NAMES}}} [--manual]\n"
    f"  strix auth status\n  strix auth logout [{_NAMES}]"
)


def run_auth(argv: list[str]) -> int:
    """Entry point for ``strix auth …``. Returns a process exit code."""
    console = Console()
    # Bare `strix auth` (no subcommand) defaults to login.
    subcommand = argv[0] if argv else "login"
    rest = argv[1:]

    if subcommand in ("-h", "--help", "help"):
        console.print(_USAGE, markup=False)
        return 0

    handlers: dict[str, Callable[[], int]] = {
        "login": lambda: _login(console, rest),
        "status": lambda: _status(console),
        "logout": lambda: _logout(console, rest),
    }
    handler = handlers.get(subcommand)
    if handler is not None:
        return handler()

    console.print(f"[red]Unknown auth command:[/] {subcommand}\n")
    console.print(_USAGE, markup=False)
    return 2


def _login(console: Console, argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="strix auth login", add_help=True)
    parser.add_argument(
        "provider",
        nargs="?",
        default=DEFAULT_PROVIDER,
        help=f"Model subscription to sign in with: {_NAMES} (default: {DEFAULT_PROVIDER}).",
    )
    parser.add_argument(
        "--manual",
        action="store_true",
        help="Skip the local callback server and paste the code or redirect URL by hand.",
    )
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:  # argparse already printed the message
        return int(exc.code or 2)

    plan = subscription.for_name(args.provider)
    if plan is None:
        console.print(f"[red]Unsupported provider:[/] {args.provider}. Use one of: {_NAMES}.")
        return 2

    console.print()
    console.print(f"[bold]Signing in with {plan.label}[/] [dim](provider: {plan.name})[/]")
    console.print(
        f"[dim]This uses your {plan.plan} plan for inference instead of a metered API key.[/]"
    )
    console.print()

    try:
        record = _run_oauth_flow(console, plan, manual=args.manual)
    except oauth.OAuthError as exc:
        return _fail(console, exc)
    except KeyboardInterrupt:
        console.print("\n[yellow]Sign-in cancelled.[/]")
        return 130

    plan.save_record(record)
    _print_success(console, plan)
    return 0


def _run_oauth_flow(console: Console, plan: Subscription, *, manual: bool) -> dict[str, Any]:
    """Drive the browser (or manual) OAuth flow and return a token record."""
    flow = plan.login
    verifier, challenge = oauth.generate_pkce()
    state = oauth.create_state()
    server = None if manual else _try_start_callback_server(flow, plan.label)
    if server is not None:
        redirect_uri = flow.redirect_uri(server.port)
    else:
        redirect_uri = flow.manual_redirect_uri or flow.redirect_uri(flow.callback_ports[0])
    authorize_url = flow.authorize_url(challenge, state, redirect_uri)

    console.print("Open this URL in your browser to authorize:")
    # Soft wrap leaves the URL on one logical line, so it copies intact.
    console.print(f"[cyan]{authorize_url}[/]", soft_wrap=True)
    console.print()
    if not manual:
        try:
            webbrowser.open(authorize_url)
        except Exception:  # noqa: BLE001 - opening a browser is best-effort
            logger.debug("could not open browser", exc_info=True)

    if server is not None:
        console.print("[dim]Waiting for you to finish signing in…[/]")
        result = server.wait(_CALLBACK_TIMEOUT_S)
        server.shutdown()
        if result is not None:
            code, returned_state, error = result
            if error:
                raise oauth.OAuthError("oauth_error", error)
            return _finish(
                flow, code, returned_state, verifier, state, redirect_uri, require_state=True
            )
        console.print("[yellow]Timed out waiting for the browser. Falling back to manual paste.[/]")

    # Manual fallback: the user pastes the code the provider's page shows, or the
    # redirect URL (the browser lands on a localhost page that won't load if no
    # server is up; the address bar still holds the code+state).
    console.print()
    prompt = (
        f"Paste the code {plan.label} shows after you sign in (code#state): "
        if redirect_uri == flow.manual_redirect_uri
        else "Paste the full redirect URL (or code#state): "
    )
    try:
        pasted = console.input(prompt).strip()
    except EOFError as exc:
        raise oauth.OAuthError("no_input", "nothing was pasted") from exc
    code, returned_state = oauth.parse_redirect_input(pasted)
    return _finish(flow, code, returned_state, verifier, state, redirect_uri, require_state=False)


def _finish(
    flow: LoginFlow,
    code: str | None,
    returned_state: str | None,
    verifier: str,
    expected_state: str,
    redirect_uri: str,
    *,
    require_state: bool,
) -> dict[str, Any]:
    if not code:
        raise oauth.OAuthError("no_code", "no authorization code found in the redirect")
    # The loopback callback always carries state, so a missing or mismatched
    # value there is forged (CSRF) and must be rejected. Manual paste is
    # user-initiated (the user copies their own redirect), so state is only
    # validated when the pasted value includes it.
    if require_state and returned_state is None:
        raise oauth.OAuthError("state_mismatch", "missing state in callback; possible CSRF")
    if returned_state is not None and returned_state != expected_state:
        raise oauth.OAuthError("state_mismatch", "state did not match; possible CSRF")
    return flow.exchange_code(code, verifier, expected_state, redirect_uri)


class _CallbackServer:
    """A one-shot local HTTP server that catches the OAuth redirect."""

    def __init__(self, httpd: HTTPServer, event: threading.Event, holder: dict[str, Any]) -> None:
        self._httpd = httpd
        self._event = event
        self._holder = holder
        self.port: int = httpd.server_address[1]
        self._thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        self._thread.start()

    def wait(self, timeout: float) -> tuple[str | None, str | None, str | None] | None:
        if not self._event.wait(timeout):
            return None
        return (
            self._holder.get("code"),
            self._holder.get("state"),
            self._holder.get("error"),
        )

    def shutdown(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()


def _try_start_callback_server(flow: LoginFlow, label: str) -> _CallbackServer | None:
    event = threading.Event()
    holder: dict[str, Any] = {}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args: Any) -> None:  # silence default stderr logging
            pass

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            if parsed.path != flow.callback_path:
                self.send_response(404)
                self.end_headers()
                return
            query = parse_qs(parsed.query)
            holder["code"] = oauth.first_param(query, "code")
            holder["state"] = oauth.first_param(query, "state")
            holder["error"] = oauth.first_param(query, "error_description") or oauth.first_param(
                query, "error"
            )
            body = _render_callback_html(label).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            event.set()

    for port in flow.callback_ports:
        try:
            httpd = HTTPServer(("127.0.0.1", port), Handler)
        except OSError:
            logger.debug("could not bind callback port %d", port, exc_info=True)
            continue
        return _CallbackServer(httpd, event, holder)
    return None


def _status(console: Console) -> int:
    settings = load_settings()
    active = subscription.for_model(settings.llm.model)
    signed_in = [plan for plan in subscription.ALL if plan.is_authenticated()]
    if not signed_in:
        console.print(
            f"[yellow]Not signed in.[/] Run [cyan]strix auth login {{{_NAMES}}}[/] to sign in."
        )
        return 1
    for plan in signed_in:
        record = plan.read_record() or {}
        console.print(f"[green]Signed in[/] with a {plan.label} subscription.")
        if record.get("account_id"):
            console.print(f"  Account: [bold]{record['account_id']}[/]")
        if active is plan:
            console.print(f"  Runs use the subscription (STRIX_LLM=[bold]{settings.llm.model}[/]).")
        else:
            console.print(
                f"  [yellow]Note:[/] set [cyan]STRIX_LLM[/] to e.g. [cyan]{plan.example_model}[/] "
                "to run on the subscription."
            )
    return 0


def _logout(console: Console, argv: list[str]) -> int:
    if not argv:
        for plan in subscription.ALL:
            plan.logout()
        console.print("[green]Signed out.[/] Stored subscription credentials removed.")
        return 0
    named = subscription.for_name(argv[0])
    if named is None:
        console.print(f"[red]Unsupported provider:[/] {argv[0]}. Use one of: {_NAMES}.")
        return 2
    named.logout()
    console.print(f"[green]Signed out.[/] Stored {named.label} subscription credentials removed.")
    return 0


def _fail(console: Console, exc: oauth.OAuthError) -> int:
    error_text = Text()
    error_text.append("SIGN-IN FAILED", style="bold red")
    error_text.append("\n\n", style="white")
    error_text.append(f"{exc}", style="white")
    console.print()
    console.print(
        Panel(
            error_text,
            title="[bold white]STRIX",
            title_align="left",
            border_style="red",
            padding=(1, 2),
        )
    )
    return 1


def _print_success(console: Console, plan: Subscription) -> None:
    text = Text()
    text.append(f"Signed in with your {plan.label} subscription", style="bold #22c55e")
    text.append("\n\n", style="white")
    text.append("Set ", style="white")
    text.append("STRIX_LLM", style="bold white")
    text.append(" to a ", style="white")
    text.append(f"{plan.name}/", style="bold cyan")
    text.append(" model (e.g. ", style="white")
    text.append(plan.example_model, style="bold cyan")
    text.append(f") — runs are billed to your {plan.label} plan.", style="white")
    text.append("\n\n", style="white")
    text.append("Run a scan as usual, e.g. ", style="white")
    text.append("strix --target https://example.com", style="bold cyan")
    console.print()
    console.print(
        Panel(
            text,
            title="[bold white]STRIX",
            title_align="left",
            border_style="#22c55e",
            padding=(1, 2),
        )
    )
    console.print()


_LOGO_PATH = Path(__file__).resolve().parent.parent / "viewer" / "static" / "logo.png"


def _logo_img_tag() -> str:
    """Return an ``<img>`` for the Strix logo as an inline data URI, or "".

    The callback page is served offline by the local OAuth server, so the logo
    is embedded rather than linked. Missing/unreadable file degrades to just the
    "Strix" wordmark.
    """
    try:
        data = _LOGO_PATH.read_bytes()
    except OSError:
        return ""
    encoded = base64.b64encode(data).decode("ascii")
    return f'<img class="logo" src="data:image/png;base64,{encoded}" alt="" />'


def _render_callback_html(label: str) -> str:
    return _CALLBACK_HTML.replace("<!--LOGO-->", _logo_img_tag()).replace(
        "<!--LABEL-->", html.escape(label)
    )


_CALLBACK_HTML = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Strix — signed in</title>
<style>
  :root { color-scheme: dark; }
  * { box-sizing: border-box; }
  body {
    margin: 0; min-height: 100vh; padding: 24px;
    font-family: 'Geist', 'Geist Sans', ui-sans-serif, system-ui, -apple-system,
      "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
    -webkit-font-smoothing: antialiased; -moz-osx-font-smoothing: grayscale;
    background: #000; color: #ededed;
    display: flex; flex-direction: column; align-items: center; justify-content: center;
  }
  .topbar {
    position: absolute; top: 20px; left: 22px;
    display: flex; align-items: center; gap: 6px; text-decoration: none;
  }
  .topbar .logo { width: 40px; height: 40px; display: block; }
  .topbar span {
    font-size: 1.1rem; font-weight: 600; letter-spacing: -.01em; color: #fff;
    transition: color .15s ease;
  }
  .topbar:hover span { color: #c9c9c9; }
  .brand {
    font-size: 2.1rem; font-weight: 700; letter-spacing: -.02em; color: #fff;
    text-align: center; margin: 0 0 10px;
  }
  h1 {
    font-size: 1.35rem; font-weight: 600; letter-spacing: -.01em; color: #f5f5f5;
    text-align: center; margin: 0 0 28px;
  }
  .card {
    width: 100%; max-width: 430px; text-align: center;
    background: #171717; border: 1px solid rgba(255, 255, 255, .06);
    border-radius: 24px; padding: 40px 40px 34px;
  }
  .badge {
    margin: 0 auto 22px; width: 52px; height: 52px; border-radius: 50%;
    display: flex; align-items: center; justify-content: center; font-size: 23px; color: #fff;
    background: rgba(255, 255, 255, .05); border: 1px solid rgba(255, 255, 255, .14);
  }
  .msg { margin: 0 auto; max-width: 34ch; color: #b5b5b5; line-height: 1.6; font-size: .98rem; }
  .rule { height: 1px; background: rgba(255, 255, 255, .07); margin: 26px 0 0; }
  .tagline { margin: 22px 0 0; color: #7c7c7c; font-size: .9rem; line-height: 1.55; }
  .tagline b { color: #ededed; font-weight: 500; }
  .links {
    margin-top: 18px; display: flex; gap: 8px; justify-content: center;
    align-items: center; flex-wrap: wrap; font-size: .84rem;
  }
  .links a { color: #a3a3a3; text-decoration: none; transition: color .15s ease; }
  .links a:hover { color: #fff; }
  .links .dot { color: #3a3a3a; }
  .close { margin: 24px 0 0; color: #5a5a5a; font-size: .78rem; text-align: center; }
</style></head>
<body>
  <a class="topbar" href="https://strix.ai" target="_blank" rel="noopener"
     aria-label="Strix — strix.ai">
    <!--LOGO-->
    <span>Strix</span>
  </a>
  <div class="brand">Strix</div>
  <h1>You're signed in</h1>
  <main class="card">
    <div class="badge">✓</div>
    <p class="msg">Strix is connected to your <!--LABEL--> subscription. Head back to your
      terminal — your security test runs there.</p>
    <div class="rule"></div>
    <p class="tagline">Autonomous AI hackers that <b>find and fix</b> your app's
      vulnerabilities.</p>
    <nav class="links">
      <a href="https://strix.ai" target="_blank" rel="noopener">strix.ai</a>
      <span class="dot">·</span>
      <a href="https://docs.strix.ai" target="_blank" rel="noopener">docs</a>
      <span class="dot">·</span>
      <a href="https://discord.gg/strix-ai" target="_blank" rel="noopener">community</a>
    </nav>
  </main>
  <p class="close">You can close this tab.</p>
</body></html>"""


__all__ = ["run_auth"]
