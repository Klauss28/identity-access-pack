"""Two small web applications of a made-up clinic, "Kartelat" and "Faturimi", that sign in through Keycloak.

They use the OpenID Connect authorization code flow with PKCE, state and nonce. Every page view asks Keycloak, over
the back channel, whether the session is still alive. That is why signing out in one application ends the other too.
"""

import base64
import hashlib
import hmac
import json
import os
import secrets
import sys
import threading
import time
import urllib.parse
from dataclasses import dataclass, field
from datetime import datetime
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import http, page
from .keycloak import MFA_REFERENCE

LANG_COOKIE = "idpack_lang"
PENDING_SECONDS = 600
MAX_SESSIONS = 500
CLOCK_SKEW = 30


# --- OpenID Connect ----------------------------------------------------------------------------------------------


class SignInError(RuntimeError):
    """The sign-in was refused. The message is for the log and the tests, not for the page."""


class SessionEnded(RuntimeError):
    """Keycloak no longer knows this session."""


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _claims(token: str) -> dict:
    try:
        header, body, _ = token.split(".")
        parts = [json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))) for part in (header, body)]
    except (ValueError, AttributeError):
        raise SignInError("the ID token can't be read") from None
    if not all(isinstance(part, dict) for part in parts) or str(parts[0].get("alg", "none")).lower() == "none":
        raise SignInError("the ID token is not signed")
    return parts[1]


@dataclass(frozen=True)
class Pending:
    """A sign-in that was started and has not come back yet."""

    nonce: str
    verifier: str
    started: float


class Provider:
    """The Keycloak realm, as an application sees it."""

    def __init__(self, base_url: str, realm: str):
        self.issuer = f"{base_url.rstrip('/')}/realms/{urllib.parse.quote(realm, safe='')}"
        config, _ = http.request("GET", f"{self.issuer}/.well-known/openid-configuration")
        config = config if isinstance(config, dict) else {}
        if config.get("issuer") != self.issuer:
            raise SignInError(f"the server calls itself {config.get('issuer')}, not {self.issuer}")
        names = ("authorization", "token", "userinfo", "end_session")
        addresses = [config.get(f"{name}_endpoint") for name in names]
        if not all(isinstance(address, str) for address in addresses):
            raise SignInError("the server does not say where its sign-in addresses are")
        self.authorization, self.token, self.userinfo, self.end_session = addresses

    def start(self, client_id: str, redirect_uri: str, lang: str) -> tuple[str, str, Pending]:
        """(address of the sign-in page, state, what to remember until the person comes back)"""
        state = secrets.token_urlsafe(24)
        pending = Pending(secrets.token_urlsafe(24), secrets.token_urlsafe(48), time.time())
        query = {
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "scope": "openid profile email",
            "state": state,
            "nonce": pending.nonce,
            "code_challenge": _b64(hashlib.sha256(pending.verifier.encode()).digest()),
            "code_challenge_method": "S256",
            "ui_locales": lang,
        }
        return f"{self.authorization}?{urllib.parse.urlencode(query)}", state, pending

    def exchange(self, client_id: str, redirect_uri: str, code: str, pending: Pending) -> tuple[dict, dict]:
        """Turn the one-time code into tokens. Returns (tokens, checked claims of the ID token)."""
        form = {
            "grant_type": "authorization_code",
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "code": code,
            "code_verifier": pending.verifier,
        }
        tokens = self._tokens(form)
        return tokens, self.check_id_token(tokens.get("id_token"), client_id, pending.nonce)

    def check_id_token(self, token: str, client_id: str, nonce: str) -> dict:
        """The token came straight from the token endpoint, not through the browser, so its content is checked and
        its signature is not needed."""
        claims = _claims(token)
        audience = claims.get("aud")
        audience = audience if isinstance(audience, list) else [audience]
        if claims.get("iss") != self.issuer:
            raise SignInError("the ID token comes from another issuer")
        if client_id not in audience or claims.get("azp", client_id) != client_id:
            raise SignInError("the ID token is for another application")
        if not hmac.compare_digest(str(claims.get("nonce", "")).encode(), nonce.encode()):
            raise SignInError("the nonce does not match")
        if not isinstance(claims.get("exp"), (int, float)) or claims["exp"] < time.time() - CLOCK_SKEW:
            raise SignInError("the ID token has expired")
        if not claims.get("sub"):
            raise SignInError("the ID token names nobody")
        return claims

    def user(self, access_token: str) -> dict:
        try:
            user, _ = http.request("GET", self.userinfo, token=access_token)
            if not isinstance(user, dict):
                raise http.HttpError(200, "the user information can't be read")
            return user
        except http.HttpError as error:
            if error.status == 401:
                raise SessionEnded from None
            raise

    def _tokens(self, form: dict) -> dict:
        tokens, _ = http.request("POST", self.token, form=form)
        if not isinstance(tokens, dict) or not isinstance(tokens.get("access_token"), str):
            raise http.HttpError(200, "the answer has no access token")
        return tokens

    def refresh(self, client_id: str, refresh_token: str) -> dict:
        form = {"grant_type": "refresh_token", "client_id": client_id, "refresh_token": refresh_token}
        try:
            return self._tokens(form)
        except http.HttpError as error:
            if error.status in (400, 401):
                raise SessionEnded from None
            raise

    def sign_out_url(self, client_id: str, id_token: str, back_to: str) -> str:
        query = {"client_id": client_id, "id_token_hint": id_token, "post_logout_redirect_uri": back_to}
        return f"{self.end_session}?{urllib.parse.urlencode(query)}"


# --- The applications --------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class DemoApp:
    id: str
    roles: frozenset[str]  # who sees the data
    names: dict[str, str]
    title: dict[str, str]
    heads: dict[str, list[str]]
    rows: dict[str, list[list[str]]]


KARTELAT = DemoApp(
    id="kartelat",
    roles=frozenset({"mjek"}),
    names={"sq": "Kartelat", "en": "Patient files"},
    title={"sq": "Kartelat e pacientëve", "en": "Patient files"},
    heads={"sq": ["Pacienti", "Vizita e fundit", "Shënimi"], "en": ["Patient", "Last visit", "Note"]},
    rows={
        "sq": [
            ["Pacienti Shembull 1", "14.12.2026", "Kontroll vjetor"],
            ["Pacienti Shembull 2", "17.12.2026", "Analiza gjaku, gjithçka në rregull"],
            ["Pacienti Shembull 3", "21.12.2026", "Vizita tjetër në janar"],
        ],
        "en": [
            ["Example patient 1", "14.12.2026", "Yearly check"],
            ["Example patient 2", "17.12.2026", "Blood test, all fine"],
            ["Example patient 3", "21.12.2026", "Next visit in January"],
        ],
    },
)
FATURIMI = DemoApp(
    id="faturimi",
    roles=frozenset({"mjek", "recepsion"}),
    names={"sq": "Faturimi", "en": "Billing"},
    title={"sq": "Faturat e fundit", "en": "Latest invoices"},
    heads={"sq": ["Pacienti", "Shërbimi", "Shuma", "Gjendja"], "en": ["Patient", "Service", "Amount", "Status"]},
    rows={
        "sq": [
            ["Pacienti Shembull 1", "Kontroll vjetor", "3 000 lekë", "Paguar"],
            ["Pacienti Shembull 2", "Analiza gjaku", "1 800 lekë", "Paguar"],
            ["Pacienti Shembull 3", "Vizitë", "2 500 lekë", "Pa paguar"],
        ],
        "en": [
            ["Example patient 1", "Yearly check", "3,000 lek", "Paid"],
            ["Example patient 2", "Blood test", "1,800 lek", "Paid"],
            ["Example patient 3", "Visit", "2,500 lek", "Not paid"],
        ],
    },
)

TEXTS = {
    "sq": {
        "made_up": "Klinikë shembull. Të gjitha të dhënat janë të sajuara.",
        "who": "Kush ka hyrë",
        "name": "Emri",
        "username": "Përdoruesi",
        "email": "E-maili",
        "through": "Aplikacioni",
        "roles": "Rolet",
        "no_roles": "asnjë",
        "when": "Ora e hyrjes",
        "second": "Faktori i dytë",
        "second_yes": "Po, me kodin nga telefoni",
        "second_no": "Jo në këtë hyrje. Në hyrjen e parë lidhet telefoni; që nga hyrja tjetër kërkohet kodi.",
        "no_data": "Llogaria juaj nuk i hap këto të dhëna. Ato i shohin vetëm rolet: {roles}.",
        "open_other": "Hapni: {name}",
        "sign_out": "Dilni nga të gjitha",
        "signed_out": "Dolët",
        "signed_out_text": "Hyrja juaj u mbyll te të dy aplikacionet, jo vetëm te ky.",
        "again": "Hyni përsëri",
        "failed": "Hyrja nuk u krye",
        "failed_text": "Përgjigjja nuk i përkiste kësaj hyrjeje ose kishte skaduar. Provoni edhe një herë.",
        "down": "Keycloak nuk përgjigjet",
        "down_text": "Aplikacioni nuk e kontrollon dot hyrjen tani. Provoni pas pak.",
        "not_found": "Kjo faqe nuk ekziston",
        "home": "Kthehuni në fillim",
        "other_lang": "English",
    },
    "en": {
        "made_up": "Example clinic. All the data is made up.",
        "who": "Who is signed in",
        "name": "Name",
        "username": "User name",
        "email": "E-mail",
        "through": "Application",
        "roles": "Roles",
        "no_roles": "none",
        "when": "Signed in at",
        "second": "Second factor",
        "second_yes": "Yes, with the code from the phone",
        "second_no": "Not in this sign-in. The first one connects the phone; after that the code is always asked.",
        "no_data": "Your account does not open this data. Only these roles see it: {roles}.",
        "open_other": "Open: {name}",
        "sign_out": "Sign out of everything",
        "signed_out": "You are signed out",
        "signed_out_text": "Your sign-in ended in both applications, not only in this one.",
        "again": "Sign in again",
        "failed": "The sign-in did not work",
        "failed_text": "The answer did not belong to this sign-in, or it was too old. Please try again.",
        "down": "Keycloak does not answer",
        "down_text": "The application can't check the sign-in right now. Please try again in a moment.",
        "not_found": "This page does not exist",
        "home": "Back to the start",
        "other_lang": "Shqip",
    },
}

CSS = """
.top{display:flex;flex-wrap:wrap;gap:8px 16px;align-items:baseline;justify-content:space-between}
dl{display:grid;grid-template-columns:minmax(120px,max-content) 1fr;gap:6px 18px;margin:12px 0}
dt{color:var(--muted)}dd{margin:0;overflow-wrap:anywhere}
.actions{display:flex;flex-wrap:wrap;gap:10px;margin:24px 0}.actions form{margin:0}
.button{display:inline-block;font:inherit;font-weight:600;padding:10px 16px;border-radius:8px;cursor:pointer;
border:1px solid var(--accent);background:var(--accent);color:#fff;text-decoration:none}
.button.plain{background:#fff;color:var(--accent)}
a{color:var(--accent)}:focus-visible{outline:3px solid var(--ink);outline-offset:2px}
"""


@dataclass
class Session:
    pending: dict[str, Pending] = field(default_factory=dict)
    tokens: dict = field(default_factory=dict)
    claims: dict = field(default_factory=dict)
    renew_at: float = 0.0
    seen: float = field(default_factory=time.time)
    lock: threading.Lock = field(default_factory=threading.Lock)

    def keep(self, tokens: dict) -> None:
        self.tokens = self.tokens | tokens
        self.renew_at = time.time() + max(1, tokens.get("expires_in", 60) - 10)


class AppServer(ThreadingHTTPServer):
    daemon_threads = True
    # On Windows "reuse" would let two programs listen on the same port without an error.
    allow_reuse_address = os.name != "nt"

    def __init__(self, app: DemoApp, port: int, provider: Provider):
        super().__init__(("127.0.0.1", port), Handler)
        self.app = app
        self.provider = provider
        self.base = f"http://127.0.0.1:{self.server_port}"
        self.cookie = f"{app.id}_session"
        self.other: AppServer | None = None
        self.sessions: dict[str, Session] = {}
        self.guard = threading.Lock()

    def handle_error(self, request, client_address) -> None:
        """Browsers open connections ahead and drop them. That is no reason for a page of errors on the screen."""
        if not isinstance(sys.exception(), ConnectionError):
            super().handle_error(request, client_address)

    def session(self, sid: str) -> Session | None:
        with self.guard:
            found = self.sessions.get(sid)
            if found:
                found.seen = time.time()
            return found

    def add_session(self, session: Session) -> str:
        sid = secrets.token_urlsafe(32)
        with self.guard:
            while len(self.sessions) >= MAX_SESSIONS:
                del self.sessions[min(self.sessions, key=lambda key: self.sessions[key].seen)]
            self.sessions[sid] = session
        return sid

    def drop_session(self, sid: str) -> Session | None:
        with self.guard:
            return self.sessions.pop(sid, None)

    def current_user(self, session: Session) -> dict:
        """Ask Keycloak who this is, now. Raises SessionEnded after a sign-out anywhere."""
        with session.lock:
            if time.time() >= session.renew_at:
                session.keep(self.provider.refresh(self.app.id, session.tokens.get("refresh_token", "")))
            user = self.provider.user(session.tokens["access_token"])
        if user.get("sub") != session.claims["sub"]:
            raise SessionEnded
        return user


class Handler(BaseHTTPRequestHandler):
    server: AppServer
    server_version = "idpack-demo"
    sys_version = ""
    timeout = 30

    def log_message(self, *args) -> None:  # addresses hold one-time codes, so nothing is logged
        pass

    def do_GET(self) -> None:
        self._handle({"/": self._home, "/login": self._login, "/callback": self._callback, "/signed-out": self._bye})

    def do_POST(self) -> None:
        length = self.headers.get("Content-Length") or "0"
        if not (length.isascii() and length.isdigit()):
            self.send_error(400)
            return
        self.rfile.read(min(int(length), 10_000))
        self._handle({"/logout": self._logout})

    def _handle(self, routes: dict) -> None:
        parts = urllib.parse.urlsplit(self.path)
        self.query = {key: values[0] for key, values in urllib.parse.parse_qs(parts.query).items()}
        self.new_cookies: list[str] = []
        try:
            self.cookies = {key: morsel.value for key, morsel in SimpleCookie(self.headers.get("Cookie")).items()}
        except CookieError:
            self.cookies = {}
        self.lang = self.query.get("lang") or self.cookies.get(LANG_COOKIE)
        if self.lang not in TEXTS:
            self.lang = "en"
        elif self.query.get("lang"):
            self._set_cookie(LANG_COOKIE, self.lang, 86400)
        self.text = TEXTS[self.lang]
        if self.headers.get("Host") != urllib.parse.urlsplit(self.server.base).netloc:
            # "localhost" would lose the cookies, and a foreign name that points here gets nothing.
            self._redirect(f"{self.server.base}/")
            return
        try:
            try:
                routes.get(parts.path, self._not_found)()
            except (http.HttpError, OSError):
                self._message(503, "down", "down_text", "/", "again")
        except ConnectionError:
            pass  # the browser went away

    # Pages

    def _home(self) -> None:
        session = self.server.session(self.cookies.get(self.server.cookie, ""))
        if session is None or not session.claims:
            self._redirect("/login")
            return
        try:
            user = self.server.current_user(session)
        except SessionEnded:
            self.server.drop_session(self.cookies[self.server.cookie])
            self._redirect("/login")
            return
        self._page(200, self.server.app.names[self.lang], self._signed_in(user, session.claims))

    def _login(self) -> None:
        sid = self.cookies.get(self.server.cookie, "")
        session = self.server.session(sid)
        if session is None:
            session = Session()
            self._set_cookie(self.server.cookie, self.server.add_session(session))
        url, state, pending = self.server.provider.start(
            self.server.app.id, f"{self.server.base}/callback", self.lang
        )
        now = time.time()
        with session.lock:
            fresh = {key: old for key, old in session.pending.items() if now - old.started < PENDING_SECONDS}
            session.pending = dict(list(fresh.items())[-9:]) | {state: pending}
        self._redirect(url)

    def _callback(self) -> None:
        sid = self.cookies.get(self.server.cookie, "")
        session = self.server.session(sid)
        pending = None
        if session:
            with session.lock:
                pending = session.pending.pop(self.query.get("state", ""), None)
        # The state must be one that this very browser started a short time ago.
        if pending is None or time.time() - pending.started > PENDING_SECONDS or "code" not in self.query:
            self._message(400, "failed", "failed_text", "/login", "again")
            return
        try:
            tokens, claims = self.server.provider.exchange(
                self.server.app.id, f"{self.server.base}/callback", self.query["code"], pending
            )
            # Asked here already, or a session that Keycloak refuses would send the browser round in circles.
            if self.server.provider.user(tokens["access_token"]).get("sub") != claims["sub"]:
                raise SignInError("the user information is about somebody else")
        except (SignInError, SessionEnded, http.HttpError) as error:
            if isinstance(error, http.HttpError) and error.status not in (400, 401):
                raise
            self._message(400, "failed", "failed_text", "/login", "again")
            return
        # A new session number after the sign-in, so that an older one is worth nothing.
        self.server.drop_session(sid)
        signed_in = Session(claims=claims)
        signed_in.keep(tokens)
        self._set_cookie(self.server.cookie, self.server.add_session(signed_in))
        self._redirect("/")

    def _logout(self) -> None:
        if self.headers.get("Origin", self.server.base) != self.server.base:
            self._message(403, "failed", "failed_text", "/", "home")
            return
        session = self.server.drop_session(self.cookies.get(self.server.cookie, ""))
        self._set_cookie(self.server.cookie, "", 0)
        back = f"{self.server.base}/signed-out"
        if session and session.tokens.get("id_token"):
            back = self.server.provider.sign_out_url(self.server.app.id, session.tokens["id_token"], back)
        self._redirect(back)

    def _bye(self) -> None:
        self._message(200, "signed_out", "signed_out_text", "/", "again")

    def _not_found(self) -> None:
        self._message(404, "not_found", None, "/", "home")

    # HTML. Every value that is not written in this file goes through page.esc.

    def _signed_in(self, user: dict, claims: dict) -> str:
        app, text = self.server.app, self.text
        roles = sorted(str(role) for role in user.get("roles") or [] if not str(role).startswith("default-roles-"))
        roles = [role for role in roles if role not in ("offline_access", "uma_authorization")]
        second = MFA_REFERENCE in (claims.get("amr") or [])
        when = datetime.fromtimestamp(claims.get("auth_time") or claims.get("iat") or time.time())
        facts = [
            ("name", user.get("name") or "", ""),
            ("username", user.get("preferred_username") or "", ' id="username"'),
            ("email", user.get("email") or "", ""),
            ("through", app.names[self.lang], ""),
            ("roles", ", ".join(roles) or text["no_roles"], ' id="roles"'),
            ("when", when.strftime("%d.%m.%Y %H:%M:%S"), ""),
            (
                "second",
                text["second_yes" if second else "second_no"],
                f' id="second-factor" data-used="{"yes" if second else "no"}"',
            ),
        ]
        rows = "".join(f"<dt>{page.esc(text[key])}</dt><dd{mark}>{page.esc(v)}</dd>" for key, v, mark in facts)
        if app.roles & set(roles):
            heads = "".join(f'<th scope="col">{page.esc(head)}</th>' for head in app.heads[self.lang])
            lines = "".join(
                "<tr>" + "".join(f"<td>{page.esc(cell)}</td>" for cell in row) + "</tr>"
                for row in app.rows[self.lang]
            )
            data = f'<div class="table"><table id="data"><tr>{heads}</tr>{lines}</table></div>'
        else:
            who = text["no_data"].format(roles=", ".join(sorted(app.roles)))
            data = f'<p class="note" id="no-data">{page.esc(who)}</p>'
        other = ""
        if self.server.other:
            name = text["open_other"].format(name=self.server.other.app.names[self.lang])
            other = f'<a class="button" href="{page.esc(self.server.other.base)}/">{page.esc(name)}</a>'
        return (
            f"<h2>{page.esc(text['who'])}</h2><dl>{rows}</dl>"
            f'<div class="actions">{other}<form method="post" action="/logout">'
            f'<button class="button plain">{page.esc(text["sign_out"])}</button></form></div>'
            f"<h2>{page.esc(app.title[self.lang])}</h2>{data}"
        )

    def _message(self, status: int, title: str, body: str | None, link: str, link_text: str) -> None:
        text = self.text
        paragraph = f"<p>{page.esc(text[body])}</p>" if body else ""
        self._page(
            status,
            text[title],
            f'<h2 id="{title}">{page.esc(text[title])}</h2>{paragraph}'
            f'<div class="actions"><a class="button" href="{page.esc(link)}">{page.esc(text[link_text])}</a></div>',
        )

    def _page(self, status: int, title: str, body: str) -> None:
        text = self.text
        other_lang = "en" if self.lang == "sq" else "sq"
        path = urllib.parse.urlsplit(self.path).path
        path = path if path == "/signed-out" else "/"
        top = (
            f'<div class="top"><h1>{page.esc(self.server.app.names[self.lang])}</h1>'
            f'<a href="{path}?lang={other_lang}" lang="{other_lang}">{page.esc(text["other_lang"])}</a></div>'
            f'<p class="muted">{page.esc(text["made_up"])}</p>'
        )
        data = page.document(title, top + body, self.lang, CSS).encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self._common_headers()
        self.end_headers()
        self.wfile.write(data)

    def _redirect(self, url: str) -> None:
        self.send_response(303)
        self.send_header("Location", url)
        self.send_header("Content-Length", "0")
        self._common_headers()
        self.end_headers()

    def _common_headers(self) -> None:
        keycloak = "{0.scheme}://{0.netloc}".format(urllib.parse.urlsplit(self.server.provider.issuer))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "same-origin")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'none'; style-src 'unsafe-inline'; font-src data:; base-uri 'none'; "
            # Signing out is a form that is sent on to Keycloak and from there back to the page after sign-out.
            f"frame-ancestors 'none'; form-action 'self' {keycloak}",
        )
        for cookie in self.new_cookies:
            self.send_header("Set-Cookie", cookie)

    def _set_cookie(self, name: str, value: str, max_age: int | None = None) -> None:
        # A second value for the same name replaces the first.
        self.new_cookies = [cookie for cookie in self.new_cookies if not cookie.startswith(f"{name}=")]
        age = "" if max_age is None else f"; Max-Age={max_age}"
        self.new_cookies.append(f"{name}={value}; Path=/; HttpOnly; SameSite=Lax{age}")


def start(provider: Provider, port_files: int, port_billing: int) -> list[AppServer]:
    """Both applications, each in its own thread of this process."""
    first = AppServer(KARTELAT, port_files, provider)
    try:
        second = AppServer(FATURIMI, port_billing, provider)
    except OSError:
        first.server_close()
        raise
    first.other, second.other = second, first
    for server in (first, second):
        threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True).start()
    return [first, second]


def stop(servers: list[AppServer]) -> None:
    for server in servers:
        server.shutdown()
        server.server_close()
