"""The live demo, against a fake docker and a fake Keycloak that also plays the sign-in pages."""

import base64
import hashlib
import html
import json
import secrets
import socket
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

import pytest
from test_keycloak import FakeKeycloak, Refused

from idpack import demo, demo_apps, keycloak

USER_PASSWORD = "user-Password-never-shown"
ADMIN_PASSWORD = "root-Password-never-shown"


class Clock:
    """Real time plus what the phone has 'waited', so that no test sits out 30 seconds."""

    def __init__(self):
        self.ahead = 0.0

    def now(self):
        return time.time() + self.ahead

    def sleep(self, seconds):
        self.ahead += seconds


CLOCK = Clock()


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


class FakeSignIn(FakeKeycloak):
    """Adds the sign-in pages. Whether a code is needed comes from the flow that was set up."""

    def __init__(self, port=0, admin_password=ADMIN_PASSWORD):
        self.tabs = {}
        self.sso = {}
        self.codes = {}
        self.phones = {}
        self.used_codes = set()
        self.authorizations = []
        self.change_claims = lambda claims: claims
        super().__init__(port, admin_password)

    def handle(self, web, body):
        parts = urllib.parse.urlsplit(web.path)
        path = parts.path.split("/")
        if parts.path == "/realms/master":
            self._send(web, 200, "{}", "application/json")
            return
        if path[1] != "realms" or path[2] == "master":
            super().handle(web, body)
            return
        query = dict(urllib.parse.parse_qsl(parts.query))
        form = dict(urllib.parse.parse_qsl(body.decode(), keep_blank_values=True))
        cookies = dict(item.strip().split("=", 1) for item in (web.headers.get("Cookie") or "").split(";") if item)
        self.requests.append((web.command, parts.path))
        try:
            self._sign_in_pages(web, self.realms[path[2]], "/".join(path[3:]), query, form, cookies)
        except Refused as error:
            self._send(web, error.status, json.dumps({"error": error.text}), "application/json")

    def _send(self, web, status, text="", kind="text/html", headers=()):
        data = text.encode()
        web.send_response(status)
        for name, value in headers:
            web.send_header(name, value)
        web.send_header("Content-Type", kind)
        web.send_header("Content-Length", str(len(data)))
        web.end_headers()
        web.wfile.write(data)

    def _sign_in_pages(self, web, realm, path, query, form, cookies):
        issuer = f"{self.url}/realms/{realm.rep['realm']}"
        oidc = "protocol/openid-connect"
        if path == ".well-known/openid-configuration":
            names = {"authorization": "auth", "token": "token", "userinfo": "userinfo", "end_session": "logout"}
            config = {f"{name}_endpoint": f"{issuer}/{oidc}/{end}" for name, end in names.items()}
            self._send(web, 200, json.dumps(config | {"issuer": issuer}), "application/json")
        elif path == f"{oidc}/auth":
            client = realm.client(query["client_id"])
            assert query["redirect_uri"] in client["redirectUris"]
            assert query["code_challenge_method"] == client["attributes"]["pkce.code.challenge.method"] == "S256"
            self.authorizations.append(query)
            if (sso := cookies.get("KEYCLOAK_IDENTITY")) in self.sso:
                self._give_code(web, query, sso)
                return
            tab = secrets.token_hex(8)
            self.tabs[tab] = {"query": query, "stage": "password", "realm": realm}
            fields = '<input name="username" value=""><input type="password" name="password">'
            fields += '<input type="checkbox" name="rememberMe">'
            # The real server marks its cookies Secure also on 127.0.0.1.
            cookie = ("Set-Cookie", f"AUTH_SESSION_ID={tab}; Path=/realms/; Secure; HttpOnly; SameSite=None")
            self._send(web, 200, self._form(tab, "kc-form-login", fields), headers=[cookie])
        elif path.startswith("login-actions/"):
            tab = self.tabs.get(query["tab"])
            if tab is None or cookies.get("AUTH_SESSION_ID") != query["tab"]:
                raise Refused(400, "cookie not found")
            self._step(web, realm, query, tab, form)
        elif path == f"{oidc}/token":
            self._send(web, 200, json.dumps(self._tokens(realm, issuer, form)), "application/json")
        elif path == f"{oidc}/userinfo":
            token = (web.headers.get("Authorization") or "").removeprefix("Bearer ")
            sso = token.split(".")[0]
            if sso not in self.sso:
                raise Refused(401, "invalid_token")
            user = realm.users[self.sso[sso]["user"]]
            answer = {
                "sub": user["id"],
                "name": f"{user['firstName']} {user['lastName']}",
                "preferred_username": user["username"],
                "email": user["email"],
                "roles": sorted(self._roles(realm, user)),
            }
            self._send(web, 200, json.dumps(answer), "application/json")
        elif path == f"{oidc}/logout":
            claims = json.loads(base64.urlsafe_b64decode(query["id_token_hint"].split(".")[1] + "=="))
            client = realm.client(claims["aud"])
            assert query["post_logout_redirect_uri"] in client["attributes"]["post.logout.redirect.uris"].split("##")
            self.sso.pop(claims["sid"], None)
            self._send(web, 302, headers=[("Location", query["post_logout_redirect_uri"])])
        else:
            raise Refused(404, path)

    def _form(self, tab, name, fields, more=""):
        action = f"/realms/klinika-demo/login-actions/authenticate?session_code=x&amp;tab={tab}"
        return f'<html><body>{more}<form id="{name}" action="{action}" method="post">{fields}</form></body></html>'

    def _roles(self, realm, user):
        numbers = [n for n, group in realm.groups.items() if group["path"] in user.get("groups", [])]
        return {role["name"] for n in numbers for role in realm.group_roles[n]} | {"offline_access"}

    def _step(self, web, realm, query, tab, form):
        number = query["tab"]
        if query.get("mode") == "manual":
            assert tab["stage"] == "set up"
            self._send(web, 200, self._setup_page(number, tab, manual=True))
        elif tab["stage"] == "password":
            user = realm.users.get(form["username"])
            if user is None or form["password"] != user["credentials"][0]["value"]:
                self._send(web, 200, self._form(number, "kc-form-login", '<input name="password">'))
                return
            tab["user"] = user["username"]
            answer = realm.second_factor(self._roles(realm, user), user["username"] in self.phones)
            tab["stage"] = answer
            if answer == "asked":
                self._send(web, 200, self._form(number, "kc-otp-login-form", '<input name="otp">'))
            elif answer == "set up":
                tab["secret"] = secrets.token_hex(10)
                self._send(web, 200, self._setup_page(number, tab))
            else:
                self._sign_in(web, tab, False)
        elif tab["stage"] == "set up":
            assert form["totpSecret"] == tab["secret"] and form["mode"] == "manual"
            if form["totp"] not in self._valid_codes(tab["secret"]):
                self._send(web, 200, self._setup_page(number, tab))
                return
            self.phones[tab["user"]] = tab["secret"]
            self.used_codes.add(form["totp"])
            self._sign_in(web, tab, False)
        else:
            good = self._valid_codes(self.phones[tab["user"]]) - self.used_codes
            if form["otp"] not in good:
                self._send(web, 200, self._form(number, "kc-otp-login-form", '<input name="otp">'))
                return
            self.used_codes.add(form["otp"])
            self._sign_in(web, tab, True)

    def _setup_page(self, number, tab, manual=False):
        fields = f'<input id="totp" name="totp"><input type="hidden" name="totpSecret" value="{tab["secret"]}">'
        if not manual:
            link = f"/realms/klinika-demo/login-actions/required-action?tab={number}&amp;mode=manual"
            return self._form(number, "kc-totp-settings-form", fields, f'<a id="mode-manual" href="{link}">?</a>')
        key = base64.b32encode(tab["secret"].encode()).decode().rstrip("=")
        shown = " ".join(key[i : i + 4] for i in range(0, len(key), 4))
        return self._form(
            number,
            "kc-totp-settings-form",
            fields + '<input type="hidden" name="mode" value="manual"><input name="userLabel">',
            f'<ol><li><br><span id="kc-totp-secret-key">{shown}</span></li></ol>',
        )

    @staticmethod
    def _valid_codes(secret):
        return {demo.totp(secret.encode(), CLOCK.now() + shift) for shift in (-30, 0, 30)}

    def _sign_in(self, web, tab, with_code):
        sso = secrets.token_hex(12)
        self.sso[sso] = {"user": tab["user"], "with_code": with_code, "at": int(time.time())}
        self._give_code(web, tab["query"], sso)

    def _give_code(self, web, query, sso):
        code = secrets.token_hex(12)
        self.codes[code] = (query, sso)
        back = urllib.parse.urlencode({"state": query["state"], "code": code})
        cookie = ("Set-Cookie", f"KEYCLOAK_IDENTITY={sso}; Path=/realms/; Secure; HttpOnly; SameSite=None")
        self._send(web, 302, headers=[("Location", f"{query['redirect_uri']}?{back}"), cookie])

    def _tokens(self, realm, issuer, form):
        if form["grant_type"] == "refresh_token":
            sso = form["refresh_token"].removeprefix("refresh-")
            if sso not in self.sso:
                raise Refused(400, "invalid_grant")
            return {"access_token": f"{sso}.new", "refresh_token": f"refresh-{sso}", "expires_in": 300}
        query, sso = self.codes.pop(form["code"], ({}, None))
        challenge = b64(hashlib.sha256(form["code_verifier"].encode()).digest())
        if sso not in self.sso or challenge != query["code_challenge"] or form["client_id"] != query["client_id"]:
            raise Refused(400, "invalid_grant")
        assert form["redirect_uri"] == query["redirect_uri"]
        now = int(time.time())
        claims = {
            "iss": issuer,
            "aud": form["client_id"],
            "azp": form["client_id"],
            "sub": realm.users[self.sso[sso]["user"]]["id"],
            "nonce": query["nonce"],
            "iat": now,
            "exp": now + 300,
            "auth_time": self.sso[sso]["at"],
            "sid": sso,
        }
        mappers = realm.client(form["client_id"])["protocolMappers"]
        if any(mapper["protocolMapper"] == "oidc-amr-mapper" for mapper in mappers):
            configs = [config["config"] for config in realm.configs.values()]
            value = next((c["default.reference.value"] for c in configs if "default.reference.value" in c), None)
            claims["amr"] = [value] if value and self.sso[sso]["with_code"] else []
        return {
            "access_token": f"{sso}.{secrets.token_hex(4)}",
            "refresh_token": f"refresh-{sso}",
            "id_token": id_token(self.change_claims(claims)),
            "expires_in": 300,
        }


def id_token(claims, alg="RS256"):
    return ".".join([b64(json.dumps({"alg": alg}).encode()), b64(json.dumps(claims).encode()), "signature"])


def free_ports(count):
    probes = [socket.socket() for _ in range(count)]
    for probe in probes:
        probe.bind(("127.0.0.1", 0))
    ports = [probe.getsockname()[1] for probe in probes]
    for probe in probes:
        probe.close()
    return ports


# --- One-time codes ----------------------------------------------------------------------------------------------

RFC_TIMES = (59, 1111111109, 1111111111, 1234567890, 2000000000, 20000000000)
RFC_CODES = {
    "sha1": ("94287082", "07081804", "14050471", "89005924", "69279037", "65353130"),
    "sha256": ("46119246", "68084774", "67062674", "91819424", "90698825", "77737706"),
    "sha512": ("90693936", "25091201", "99943326", "93441116", "38618901", "47863826"),
}
RFC_KEY_LENGTH = {"sha1": 20, "sha256": 32, "sha512": 64}


@pytest.mark.parametrize("algorithm", RFC_CODES)
def test_codes_match_the_vectors_of_rfc_6238(algorithm):
    key = (b"1234567890" * 7)[: RFC_KEY_LENGTH[algorithm]]
    codes = tuple(demo.totp(key, at, digits=8, algorithm=algorithm) for at in RFC_TIMES)
    assert codes == RFC_CODES[algorithm]


def test_the_phone_never_repeats_a_code_and_its_wrong_code_is_wrong():
    clock = Clock()
    device = demo.Phone(b"12345678901234567890", clock.now, clock.sleep)
    first, second = device.code(), device.code()
    assert first != second and 0 < clock.ahead <= 31
    assert device.wrong_code() not in {demo.totp(device.key, clock.now() + 30 * n) for n in range(-2, 3)}


# --- The two applications ----------------------------------------------------------------------------------------

REAL_PHONE = demo.Phone


def phone(key):
    return REAL_PHONE(key, CLOCK.now, CLOCK.sleep)


@pytest.fixture
def clinic(monkeypatch):
    """Fake Keycloak, set up by the real code, with both applications running."""
    server = FakeSignIn()
    ports = free_ports(2)
    settings = demo.load_settings(*ports)
    kc = demo.set_up(server.url, settings, ADMIN_PASSWORD)
    demo.create_users(kc, USER_PASSWORD)
    apps = demo_apps.start(demo_apps.Provider(server.url, settings.realm), *ports)
    monkeypatch.setattr(demo, "Phone", phone)
    server.realm = server.realms["klinika-demo"]
    yield server, *apps
    demo_apps.stop(apps)
    server.close()


def sign_in(app, username):
    """A browser with this person signed in, and the page of the application."""
    browser = demo.Browser()
    page = browser.open(f"{app.base}/")
    page = browser.send(page.form_with("password"), username=username, password=USER_PASSWORD)
    page, key = demo.read_key(browser, page)
    return browser, browser.send(page.form_with("totpSecret"), totp=phone(key).code())


def raw(url, headers=None, data=None):
    """One request without following redirects."""

    class Stay(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args):
            return None

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), Stay)
    try:
        return opener.open(urllib.request.Request(url, headers=headers or {}, data=data), timeout=5)
    except urllib.error.HTTPError as error:
        return error


def test_the_whole_story(clinic):
    _, files, billing = clinic
    lines = []
    assert demo.Check(files.base, billing.base, USER_PASSWORD).run(lines.append), lines
    assert len(lines) == 8 and all(line.startswith("  ok ") for line in lines)


def test_the_check_notices_when_the_second_factor_is_not_enforced(clinic):
    server, files, billing = clinic
    server.realm.rep["browserFlow"] = "browser"
    lines = []
    assert not demo.Check(files.base, billing.base, USER_PASSWORD).run(lines.append)
    assert lines[1].startswith("  failed  The first sign-in asks to connect the phone")
    assert "6 steps were not run" in lines[-1]


def test_the_check_notices_when_the_other_application_stays_signed_in(clinic, monkeypatch):
    _, files, billing = clinic
    monkeypatch.setattr(files.provider, "sign_out_url", lambda client, token, back: back)
    lines = []
    assert not demo.Check(files.base, billing.base, USER_PASSWORD).run(lines.append)
    assert "failed  Signing out in Kartelat signs out of Faturimi too" in lines[-1]


def test_roles_decide_what_is_shown(clinic):
    _, files, billing = clinic
    browser, page = sign_in(files, "recepsioni.demo")
    assert page.texts["roles"] == "recepsion"
    assert "no-data" in page.marks and "data" not in page.marks
    assert "data" in browser.open(f"{billing.base}/").marks


def test_the_page_speaks_both_languages_and_passes_the_language_on(clinic):
    server, files, billing = clinic
    browser, page = sign_in(files, "mjeku.demo")
    assert server.authorizations[-1]["ui_locales"] == "en"
    assert "phone" in page.texts["second-factor"]
    page = browser.open(f"{files.base}/?lang=sq")
    assert "telefoni" in page.texts["second-factor"]
    browser.open(f"{billing.base}/")
    assert server.authorizations[-1]["ui_locales"] == "sq"


def test_values_from_keycloak_are_escaped(clinic):
    server, files, _ = clinic
    server.realm.users["mjeku.demo"]["firstName"] = "<script>alert(1)</script>"
    sign_in(files, "mjeku.demo")
    cookie = next(sid for sid, session in files.sessions.items() if session.claims)
    text = raw(f"{files.base}/", {"Cookie": f"{files.cookie}={cookie}"}).read().decode()
    assert "<script" not in text and html.escape("<script>alert(1)</script>") in text


def test_cookies_and_headers(clinic):
    _, files, billing = clinic
    answer = raw(f"{files.base}/login")
    cookie = answer.headers["Set-Cookie"]
    assert cookie.startswith("kartelat_session=") and "HttpOnly" in cookie and "SameSite=Lax" in cookie
    assert files.cookie != billing.cookie, "cookies of 127.0.0.1 are shared by all ports"
    policy = answer.headers["Content-Security-Policy"]
    assert "default-src 'none'" in policy and "script-src" not in policy


def test_every_sign_in_has_its_own_state_nonce_and_challenge(clinic):
    server, files, _ = clinic
    for _ in range(3):
        demo.Browser().open(f"{files.base}/")
    for key in ("state", "nonce", "code_challenge"):
        values = [query[key] for query in server.authorizations]
        assert len(set(values)) == len(values) and min(map(len, values)) >= 32


@pytest.mark.parametrize("length", ["abc", "-1", "1e3", "\u0662"])
def test_a_bad_content_length_is_refused(clinic, capfd, length):
    _, files, _ = clinic
    with socket.create_connection(("127.0.0.1", files.server_port), timeout=5) as raw_socket:
        host = f"127.0.0.1:{files.server_port}"
        raw_socket.sendall(f"POST /logout HTTP/1.0\r\nHost: {host}\r\nContent-Length: {length}\r\n\r\n".encode())
        assert b" 400 " in raw_socket.recv(100)
    assert capfd.readouterr().err == ""


@pytest.mark.parametrize("answer", [None, [], {}, {"access_token": None}, {"id_token": "x"}])
def test_tokens_that_are_not_tokens_give_a_page(clinic, monkeypatch, capfd, answer):
    server, files, _ = clinic
    monkeypatch.setattr(server, "_tokens", lambda realm, issuer, form: answer)
    _, page = sign_in(files, "mjeku.demo")
    assert page.status == 503 and "down" in page.marks
    assert capfd.readouterr().err == ""


@pytest.mark.parametrize("answer", [None, [], {"issuer": "x"}, {}])
def test_a_server_without_sign_in_addresses_is_refused(monkeypatch, answer):
    monkeypatch.setattr(demo_apps.http, "request", lambda *args, **kwargs: (answer, {}))
    with pytest.raises(demo_apps.SignInError):
        demo_apps.Provider("http://127.0.0.1:1", "x")


def test_the_script_says_only_what_is_true_for_the_demo():
    text = demo.script("f", "b", "k", demo.load_settings(demo.PORT_FILES, demo.PORT_BILLING))
    assert "Nobody gets into these two applications without the second factor" in text
    assert "administrator of this demo signs in with the password alone" in text


def test_a_state_that_this_browser_did_not_start_is_refused(clinic):
    server, files, _ = clinic
    victim = demo.Browser()
    victim.open(f"{files.base}/")
    demo.Browser().open(f"{files.base}/")
    foreign = server.authorizations[-1]["state"]
    before = len(server.requests)
    for state in (foreign, "made-up", ""):
        page = victim.open(f"{files.base}/callback?code=abc&state={state}")
        assert page.status == 400 and "failed" in page.marks
    assert not any(path.endswith("/token") for _, path in server.requests[before:])


@pytest.mark.parametrize(
    "change",
    [
        {"nonce": "another"},
        {"nonce": None},
        {"iss": "http://127.0.0.1:1/realms/klinika-demo"},
        {"aud": "faturimi"},
        {"aud": ["kartelat", "x"], "azp": "x"},
        {"exp": 1},
        {"exp": None},
        {"sub": "somebody-else"},
    ],
)
def test_an_id_token_that_does_not_fit_is_refused(clinic, change):
    server, files, _ = clinic
    server.change_claims = lambda claims: claims | change
    _, page = sign_in(files, "mjeku.demo")
    assert page.status == 400 and "failed" in page.marks
    assert not any(session.claims for session in files.sessions.values())


def test_an_unsigned_or_broken_id_token_is_refused(clinic):
    _, files, _ = clinic
    for token in (id_token({"sub": "x"}, alg="none"), "a.b", "", None, "!.!.!"):
        with pytest.raises(demo_apps.SignInError):
            files.provider.check_id_token(token, "kartelat", "n")


def test_the_session_number_changes_at_sign_in(clinic):
    _, files, _ = clinic
    browser = demo.Browser()
    page = browser.open(f"{files.base}/")
    before = set(files.sessions)
    page = browser.send(page.form_with("password"), username="mjeku.demo", password=USER_PASSWORD)
    page, key = demo.read_key(browser, page)
    browser.send(page.form_with("totpSecret"), totp=phone(key).code())
    assert len(before) == 1 and len(files.sessions) == 1
    assert not set(files.sessions) & before


def test_an_expired_access_token_is_renewed_and_an_ended_session_is_noticed(clinic):
    server, files, _ = clinic
    browser, _ = sign_in(files, "mjeku.demo")
    session = next(item for item in files.sessions.values() if item.claims)
    session.renew_at = 0
    assert browser.open(f"{files.base}/").kind == "application"
    assert session.tokens["access_token"].endswith(".new")
    server.sso.clear()
    assert browser.open(f"{files.base}/").kind == "password"


def test_when_keycloak_is_away_the_page_says_so(clinic, monkeypatch):
    _, files, _ = clinic
    browser, _ = sign_in(files, "mjeku.demo")
    monkeypatch.setattr(files.provider, "userinfo", f"http://127.0.0.1:{free_ports(1)[0]}/")
    page = browser.open(f"{files.base}/")
    assert page.status == 503 and "down" in page.marks


def test_when_keycloak_hangs_up_the_page_says_so(clinic, monkeypatch):
    _, files, _ = clinic
    browser, _ = sign_in(files, "mjeku.demo")

    def hang_up(token):
        raise ConnectionResetError

    monkeypatch.setattr(files.provider, "user", hang_up)
    assert browser.open(f"{files.base}/").status == 503


def test_a_browser_that_hangs_up_leaves_no_errors_on_the_screen(clinic, capfd):
    _, files, _ = clinic
    for error in (ConnectionResetError, ConnectionAbortedError):
        try:
            raise error
        except OSError:
            files.handle_error(None, ("127.0.0.1", 1))
    assert capfd.readouterr().err == ""


def test_another_host_name_is_sent_to_the_right_address(clinic):
    _, files, _ = clinic
    answer = raw(f"{files.base}/", {"Host": "evil.example"})
    assert answer.status == 303 and answer.headers["Location"] == f"{files.base}/"


def test_signing_out_from_a_foreign_page_is_refused(clinic):
    _, files, _ = clinic
    sign_in(files, "mjeku.demo")
    sid = next(sid for sid, session in files.sessions.items() if session.claims)
    headers = {"Cookie": f"{files.cookie}={sid}", "Origin": "https://evil.example"}
    assert raw(f"{files.base}/logout", headers, b"").status == 403
    assert sid in files.sessions


# --- Docker ------------------------------------------------------------------------------------------------------


class FakeProcess:
    def __init__(self, lines=(b"Keycloak starting\n",)):
        self.stdout = iter(lines)
        self.code = None

    def poll(self):
        return self.code

    def wait(self, timeout=None):
        assert self.code is not None, "the container is still there"
        return self.code

    def kill(self):
        self.code = 1


class FakeRunner:
    """A computer with docker, directly or in WSL. Every command is written down."""

    def __init__(self, programs=("docker",), distributions=(), docker_in=None, image=True):
        self.programs = programs
        self.distributions = distributions
        self.docker_in = docker_in
        self.image = image
        self.container = None  # (ID, labels)
        self.running = False
        self.calls = []
        self.started_env = {}
        self.server = None  # stays readable after the container is gone
        self.process = None
        self.dies_at_start = False
        self.name_taken = False

    def which(self, name):
        return name in self.programs

    def _docker_args(self, args):
        if args[0] == "docker":
            return args[1:] if self.docker_in is None else None
        assert args[:2] == ["wsl.exe", "-d"] and args[3:5] == ["--exec", "docker"]
        return args[5:] if args[2] == self.docker_in else None

    def run(self, args, timeout=60):
        self.calls.append(args)
        if args[:2] == ["wsl.exe", "--list"]:
            return demo.Result(0, "\r\n".join(self.distributions))
        match self._docker_args(args):
            case None:
                return demo.Result(1, "", "Cannot be found")
            case ["version", *_]:
                return demo.Result(0, "29.5.3")
            case ["image", "inspect", *_]:
                return demo.Result(0, "sha256:1") if self.image else demo.Result(1, "", "Error: No such image")
            case ["container", "inspect", *_, name]:
                assert name == demo.CONTAINER
                if self.container is None:
                    return demo.Result(1, "", "Error response from daemon: No such container: idpack-demo")
                number, labels = self.container
                running = "true" if self.running else "false"
                return demo.Result(0, f"{number} {running} {json.dumps(labels, separators=(',', ':'))}\n")
            case ["rm", *force, "--volumes", number]:
                assert self.container and number == self.container[0]
                if self.running and not force:
                    return demo.Result(1, "", "container is running: stop the container before removing")
                self.remove()
                return demo.Result(0, number)
        raise AssertionError(f"unexpected command: {args}")

    def remove(self):
        self.container = None
        if self.process:
            self.process.code = 137
        if self.server:
            self.server.close()

    def show(self, args):
        self.calls.append(args)
        self.image = True
        return 0

    def start(self, args, env):
        self.calls.append(args)
        self.started_env = env
        if self.name_taken:
            self.container, self.running = ("other", {demo.LABEL: "another run"}), True
            self.process = FakeProcess([b"the container name is already in use\n"])
            self.process.code = 125
            return self.process
        if self.dies_at_start:
            password = env[demo.BOOTSTRAP_PASSWORD].encode()
            self.process = FakeProcess([b"no memory\n", b"password was " + password + b"\n"])
            self.process.code = 1
            return self.process
        address, port, inside = args[args.index("--publish") + 1].split(":")
        assert (address, inside) == ("127.0.0.1", "8080")
        name, value = args[args.index("--label") + 1].split("=")
        self.container = ("own1", {name: value})
        self.running = True
        self.server = FakeSignIn(int(port), env[demo.BOOTSTRAP_PASSWORD])
        self.process = FakeProcess()
        return self.process

    @property
    def text(self):
        return "\n".join(" ".join(args) for args in self.calls)


@pytest.fixture
def run_demo(monkeypatch, capsys):
    """Runs the command with free ports, and gives (exit code, everything on the screen)."""
    for name in (demo.ADMIN_ENV, demo.USER_ENV, "WSLENV"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(demo, "Phone", phone)

    def run(runner, *args, ports=None):
        ports = ports or free_ports(3)
        options = ("--port", ports[0], "--port-kartelat", ports[1], "--port-faturimi", ports[2])
        code = demo.main([*args, *map(str, options)], runner)
        seen = capsys.readouterr()
        return code, seen.out + seen.err

    return run


def test_check_runs_everything_and_cleans_up(run_demo):
    runner = FakeRunner()
    code, text = run_demo(runner, "--check")
    assert code == 0, text
    assert text.count("  ok ") == 8 and "All steps passed." in text
    assert runner.container is None
    users = runner.server.realms["klinika-demo"].users
    assert set(users) == {"mjeku.demo", "recepsioni.demo", "admin.demo"}
    passwords = [runner.started_env[demo.BOOTSTRAP_PASSWORD], users["mjeku.demo"]["credentials"][0]["value"]]
    assert all(len(password) >= 24 for password in passwords) and passwords[0] != passwords[1]
    for password in passwords:
        assert password not in text and password not in runner.text


def test_passwords_from_the_environment_stay_out_of_commands_and_output(run_demo, monkeypatch):
    monkeypatch.setenv(demo.ADMIN_ENV, ADMIN_PASSWORD)
    monkeypatch.setenv(demo.USER_ENV, USER_PASSWORD)
    runner = FakeRunner(programs=("wsl.exe",), distributions=("Ubuntu", "FedoraLinux-42"), docker_in="FedoraLinux-42")
    code, text = run_demo(runner, "--check")
    assert code == 0, text
    assert runner.started_env[demo.BOOTSTRAP_PASSWORD] == ADMIN_PASSWORD
    assert runner.started_env["WSLENV"] == f"{demo.BOOTSTRAP_NAME}/u:{demo.BOOTSTRAP_PASSWORD}/u"
    for password in (ADMIN_PASSWORD, USER_PASSWORD):
        assert password not in text and password not in runner.text
    start = next(args for args in runner.calls if "run" in args)
    assert start[:5] == ["wsl.exe", "-d", "FedoraLinux-42", "--exec", "docker"]
    assert "-d" not in start[5:] and "--detach" not in start and "--rm" in start
    assert start[start.index("--pull") + 1] == "never"


def test_the_live_demo_prints_the_script_and_ends_with_ctrl_c(run_demo, monkeypatch):
    monkeypatch.setenv(demo.ADMIN_ENV, ADMIN_PASSWORD)
    monkeypatch.setenv(demo.USER_ENV, USER_PASSWORD)

    def ctrl_c(container):
        raise KeyboardInterrupt

    monkeypatch.setattr(demo, "_wait_for_ctrl_c", ctrl_c)
    runner = FakeRunner()
    code, text = run_demo(runner)
    assert code == 0
    assert "What to click and what it shows" in text and "mjeku.demo" in text
    assert runner.container is None and "container was removed" in text
    assert USER_PASSWORD not in text and ADMIN_PASSWORD not in text


def test_a_missing_image_is_not_downloaded_by_itself(run_demo):
    runner = FakeRunner(programs=("wsl.exe",), distributions=("Fedora",), docker_in="Fedora", image=False)
    code, text = run_demo(runner, "--check")
    assert code == 1
    assert "265 MB" in text and f"wsl.exe -d Fedora docker pull {demo.IMAGE}" in text
    assert "pull" not in runner.text and " run " not in runner.text


def test_download_only_when_asked(run_demo):
    runner = FakeRunner(image=False)
    code, _ = run_demo(runner, "--check", "--download")
    assert code == 0
    assert ["docker", "pull", demo.IMAGE] in runner.calls


@pytest.mark.parametrize("running", [True, False])
def test_a_container_without_the_label_is_never_touched(run_demo, running):
    runner = FakeRunner()
    runner.container = ("foreign", {"idpack.demo.not": "1", "note": '"idpack.demo":', "nested": '{"idpack.demo":1}'})
    runner.running = running
    code, text = run_demo(runner, "--check", "--replace")
    assert code == 1 and "does not belong to this demo" in text
    assert runner.container[0] == "foreign"
    assert " rm " not in runner.text and " run " not in runner.text


def test_an_answer_about_labels_that_cannot_be_read_touches_nothing(run_demo, monkeypatch):
    runner = FakeRunner()
    real = runner.run

    def odd(args, timeout=60):
        return demo.Result(0, "some words") if "container" in args else real(args, timeout)

    runner.run = odd
    code, text = run_demo(runner, "--check")
    assert code == 1 and "left alone" in text and " rm " not in runner.text


def test_a_demo_that_is_running_is_replaced_only_when_asked(run_demo):
    runner = FakeRunner()
    runner.container, runner.running = ("running", {demo.LABEL: "1"}), True
    code, text = run_demo(runner, "--check")
    assert code == 1 and "already running" in text and "--replace" in text
    assert runner.container[0] == "running" and " rm " not in runner.text
    code, text = run_demo(runner, "--check", "--replace")
    assert code == 0 and ["docker", "rm", "--force", "--volumes", "running"] in runner.calls


def test_two_demos_started_at_the_same_time_leave_the_first_alone(run_demo):
    runner = FakeRunner()
    runner.name_taken = True
    code, text = run_demo(runner, "--check")
    assert code == 1 and "already in use" in text and "was removed" not in text
    assert runner.container[0] == "other"
    assert not [call for call in runner.calls if "rm" in call]


def test_a_container_left_by_a_crash_is_removed(run_demo):
    runner = FakeRunner()
    runner.container = ("old1", {demo.LABEL: "1"})
    code, text = run_demo(runner, "--check")
    assert code == 0 and "container of an earlier demo" in text
    assert ["docker", "rm", "--volumes", "old1"] in runner.calls


def test_a_name_taken_by_somebody_else_in_the_meantime_is_safe():
    runner = FakeRunner()
    runner.container = ("own1", {demo.LABEL: "1"})

    def replaced():
        runner.container = ("foreign", {})

    runner.remove = replaced
    assert demo.remove_own_container(demo.Docker(("docker",), runner))
    assert runner.container[0] == "foreign"


@pytest.mark.parametrize(("index", "option"), [(0, "--port"), (1, "--port-kartelat"), (2, "--port-faturimi")])
def test_a_port_in_use_is_named_with_its_option(run_demo, index, option):
    ports = free_ports(3)
    with socket.socket() as busy:
        busy.bind(("127.0.0.1", ports[index]))
        busy.listen()
        runner = FakeRunner()
        code, text = run_demo(runner, "--check", ports=ports)
    assert code == 1 and f"Port {ports[index]}" in text and f"with {option}." in text
    assert " run " not in runner.text


def test_a_demo_in_another_window_keeps_its_container(run_demo):
    ports = free_ports(3)
    with socket.socket() as busy:
        busy.bind(("127.0.0.1", ports[1]))
        busy.listen()
        runner = FakeRunner()
        runner.container, runner.running = ("running", {demo.LABEL: "1"}), True
        code, _ = run_demo(runner, "--check", ports=ports)
    assert code == 1 and runner.container[0] == "running"


def test_when_keycloak_dies_the_last_lines_are_shown_without_the_password(run_demo, monkeypatch):
    monkeypatch.setenv(demo.ADMIN_ENV, ADMIN_PASSWORD)
    runner = FakeRunner()
    runner.dies_at_start = True
    code, text = run_demo(runner, "--check")
    assert code == 1
    assert "stopped before it was ready" in text and "no memory" in text
    assert "password was ***" in text and ADMIN_PASSWORD not in text


def test_a_slow_start_ends_with_a_clear_message():
    class Slow:
        def running(self):
            return True

        def last_lines(self):
            return "  | still building"

    with pytest.raises(demo.DemoError, match="longer --timeout(.|\n)*still building"):
        demo.wait_ready(Slow(), f"http://127.0.0.1:{free_ports(1)[0]}", timeout=0.2, pause=0.05)


def test_a_short_password_for_the_users_is_refused_before_the_start(run_demo, monkeypatch):
    monkeypatch.setenv(demo.USER_ENV, "short-one")
    runner = FakeRunner()
    code, text = run_demo(runner, "--check")
    assert code == 1 and "at least 12 characters" in text and "short-one" not in text
    assert " run " not in runner.text


def test_docker_is_looked_for_in_order():
    direct = FakeRunner(programs=("docker", "wsl.exe"), distributions=("Fedora",))
    assert demo.find_docker(direct).prefix == ("docker",)
    broken_direct = FakeRunner(programs=("docker", "wsl.exe"), distributions=("A", "B"), docker_in="B")
    assert demo.find_docker(broken_direct).prefix[2] == "B"
    chosen = FakeRunner(programs=("docker", "wsl.exe"), distributions=("A", "B"), docker_in="B")
    assert demo.find_docker(chosen, "B").prefix[0] == "wsl.exe"
    assert not any(args[0] == "docker" for args in chosen.calls)
    with pytest.raises(demo.DemoError, match='no WSL distribution "C"'):
        demo.find_docker(chosen, "C")
    with pytest.raises(demo.DemoError, match="Docker"):
        demo.find_docker(FakeRunner(programs=()))


def test_the_environment_of_other_programs_has_no_demo_passwords(monkeypatch):
    monkeypatch.setenv(demo.USER_ENV, USER_PASSWORD)
    monkeypatch.setenv(demo.ADMIN_ENV, ADMIN_PASSWORD)
    script = "import os; print([k for k in os.environ if 'IDPACK' in k or 'BOOTSTRAP' in k], os.environ['WSL_UTF8'])"
    answer = demo.Runner().run([sys.executable, "-c", script])
    assert answer.out.split() == ["[]", "1"]


def test_a_started_program_gets_the_two_variables():
    script = f"import os; print(os.environ['{demo.BOOTSTRAP_PASSWORD}'] == 'x')"
    process = demo.Runner().start([sys.executable, "-c", script], {demo.BOOTSTRAP_PASSWORD: "x"})
    assert process.stdout.read().strip() == b"True"
    assert process.wait(10) == 0
    process.stdout.close()


def test_wslenv_keeps_what_was_there(monkeypatch):
    monkeypatch.setenv("WSLENV", "OTHER/p")
    docker = demo.Docker(("wsl.exe", "-d", "X", "--exec", "docker"), FakeRunner())
    assert docker.start_env({"NAME": "v"}) == {"NAME": "v", "WSLENV": "OTHER/p:NAME/u"}


def test_wsl_answers_are_read_in_both_encodings():
    assert demo._decode("FedoraLinux-42\r\n".encode("utf-16-le")).split() == ["FedoraLinux-42"]
    assert demo._decode("Mjekët".encode()) == "Mjekët"


def test_other_ports_move_the_addresses_in_the_settings():
    settings = demo.load_settings(9001, 9002)
    assert settings.apps[0].redirect_uris == ("http://127.0.0.1:9001/callback",)
    assert settings.apps[1].sign_out_uris == ("http://127.0.0.1:9002/signed-out",)
    usual = demo.load_settings(demo.PORT_FILES, demo.PORT_BILLING)
    assert usual == keycloak.read_settings(keycloak.load_json(demo.SETTINGS))
    assert {user.group for user in demo.USERS} == {group.name for group in usual.groups}


def test_the_browser_of_the_check_stays_on_this_computer():
    with pytest.raises(demo.StepFailed):
        demo.Browser().open("https://example.com/")
