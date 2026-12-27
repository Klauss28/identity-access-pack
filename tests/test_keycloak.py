"""The realm set-up, against a fake Keycloak that follows the rules of the real admin API and sign-in flows."""

import copy
import json
import re
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from idpack import http, keycloak
from idpack.kc import KeycloakAdmin

EXAMPLE = Path(__file__).resolve().parent.parent / "examples" / "klinika-demo.json"
ADMIN_PASSWORD = "admin-Password-never-shown"
CLIENT_SECRET = "client-secret-never-shown"


def _leaf(provider, requirement, config=None):
    return {"provider": provider, "requirement": requirement, "config": config}


def _builtin_browser_flow():
    """The browser flow as Keycloak 26.8 creates it."""
    return {
        "browser": [
            _leaf("auth-cookie", "ALTERNATIVE"),
            _leaf("auth-spnego", "DISABLED"),
            _leaf("identity-provider-redirector", "ALTERNATIVE"),
            {"flow": "Organization", "requirement": "ALTERNATIVE"},
            {"flow": "forms", "requirement": "ALTERNATIVE"},
        ],
        "Organization": [{"flow": "Browser - Conditional Organization", "requirement": "CONDITIONAL"}],
        "Browser - Conditional Organization": [
            _leaf("conditional-user-configured", "REQUIRED"),
            _leaf("organization", "ALTERNATIVE"),
        ],
        "forms": [
            _leaf("auth-username-password-form", "REQUIRED"),
            {"flow": "Browser - Conditional 2FA", "requirement": "CONDITIONAL"},
        ],
        "Browser - Conditional 2FA": [
            _leaf("conditional-user-configured", "REQUIRED"),
            _leaf("conditional-credential", "REQUIRED", {"credentials": "webauthn-passwordless"}),
            _leaf("auth-otp-form", "ALTERNATIVE"),
            _leaf("webauthn-authenticator", "DISABLED"),
            _leaf("auth-recovery-authn-code-form", "DISABLED"),
        ],
        "reset credentials": [
            _leaf("reset-credentials-choose-user", "REQUIRED"),
            _leaf("reset-credential-email", "REQUIRED"),
            _leaf("reset-password", "REQUIRED"),
            {"flow": "Reset - Conditional OTP", "requirement": "CONDITIONAL"},
        ],
        "Reset - Conditional OTP": [
            _leaf("conditional-user-configured", "REQUIRED"),
            _leaf("reset-otp", "REQUIRED"),
        ],
    }


class Refused(Exception):
    def __init__(self, status, text=""):
        self.status = status
        self.text = text


class FakeRealm:
    def __init__(self, server, rep):
        self.server = server
        self.rep = {
            "id": server.new_id(),
            "registrationAllowed": False,
            "enabledEventTypes": [],
            "supportedLocales": [],
            "browserFlow": "browser",
            "resetCredentialsFlow": "reset credentials",
            "resetPasswordAllowed": False,
            "failureFactor": 30,
            "waitIncrementSeconds": 60,
            "maxFailureWaitSeconds": 900,
            "eventsExpiration": 0,
            "ssoSessionIdleTimeout": 1800,
            "ssoSessionMaxLifespan": 36000,
            "attributes": {"cibaInterval": "5"},
        } | rep
        self.rep["attributes"] = {"cibaInterval": "5"} | rep.get("attributes", {})
        self.events = {"events": [], "admin-events": []}
        self.sessions = []
        self.texts = {}
        self.roles = {}
        self.add_role("offline_access")
        self.add_role("uma_authorization")
        self.add_role(f"default-roles-{rep['realm']}")
        self.groups = {}
        self.group_roles = {}
        self.clients = {}
        for name in ("account", "admin-cli", "security-admin-console"):
            self.add_client(
                {"clientId": name, "publicClient": True, "directAccessGrantsEnabled": name == "admin-cli"}
            )
        self.actions = {
            "CONFIGURE_TOTP": {
                "alias": "CONFIGURE_TOTP",
                "name": "Configure OTP",
                "providerId": "CONFIGURE_TOTP",
                "enabled": True,
                "defaultAction": False,
                "priority": 10,
                "config": {},
            }
        }
        self.users = {}
        self.configs = {}
        self.flows = {}  # alias -> {id, builtIn, topLevel, items}
        for alias, items in _builtin_browser_flow().items():
            for item in items:
                item["id"] = server.new_id()
                if config := item.pop("config", None):
                    item["config_id"] = self.add_config("browser-conditional-credential", config)
            self.flows[alias] = self._flow(items, built_in=True, top=alias in ("browser", "reset credentials"))

    def _flow(self, items, built_in=False, top=False):
        return {"id": self.server.new_id(), "builtIn": built_in, "topLevel": top, "items": items}

    def add_role(self, name, description=""):
        self.roles[name] = {"id": self.server.new_id(), "name": name, "description": description}

    def add_client(self, rep):
        number = self.server.new_id()
        client = {"id": number, "protocol": "openid-connect", "attributes": {}, "protocolMappers": []} | rep
        if not client.get("publicClient"):
            client.setdefault("secret", CLIENT_SECRET)
        client["protocolMappers"] = [{"id": self.server.new_id()} | item for item in client["protocolMappers"]]
        self.clients[number] = client
        return number

    def client(self, name):
        return next(client for client in self.clients.values() if client["clientId"] == name)

    def add_config(self, alias, config):
        if any(item["alias"] == alias for item in self.configs.values()):
            raise Refused(409, "that name is taken")
        number = self.server.new_id()
        self.configs[number] = {"id": number, "alias": alias, "config": dict(config)}
        return number

    def copy_flow(self, source, new_name):
        if new_name in self.flows:
            raise Refused(409, "flow exists")

        def copied(alias, target, top):
            items = []
            for item in self.flows[alias]["items"]:
                new = copy.deepcopy(item) | {"id": self.server.new_id()}
                if "flow" in item:
                    new["flow"] = f"{new_name} {item['flow']}"
                    copied(item["flow"], new["flow"], False)
                elif item.get("config_id"):
                    old = self.configs[item["config_id"]]
                    new["config_id"] = self.add_config(f"{new_name} {old['alias']}", old["config"])
                items.append(new)
            self.flows[target] = self._flow(items, top=top)

        copied(source, new_name, True)

    def executions(self, alias, level=0):
        result = []
        for index, item in enumerate(self.flows[alias]["items"]):
            line = {
                "id": item["id"],
                "requirement": item["requirement"],
                "level": level,
                "index": index,
                "priority": index * 10,
            }
            if "flow" in item:
                inner = self.flows[item["flow"]]
                result.append(line | {"displayName": item["flow"], "authenticationFlow": True, "flowId": inner["id"]})
                result += self.executions(item["flow"], level + 1)
            else:
                line |= {"displayName": item["provider"].title(), "providerId": item["provider"]}
                if item.get("config_id"):
                    line["authenticationConfig"] = item["config_id"]
                result.append(line)
        return result

    def item(self, execution_id):
        for flow in self.flows.values():
            for item in flow["items"]:
                if item["id"] == execution_id:
                    return item
        raise Refused(404, "Illegal execution")

    def mailbox_is_enough(self):
        """Whether the flow for a forgotten password lets somebody in who can only read the mail."""
        items = self.flows[self.rep["resetCredentialsFlow"]]["items"]
        mail = next(item for item in items if item.get("provider") == "reset-credential-email")
        config = self.configs[mail["config_id"]]["config"] if mail.get("config_id") else {}
        new_phone = next(item for item in items if "flow" in item)["requirement"] != "DISABLED"
        return config.get("force-login") != "true" or new_phone

    # What the flow in use does with a person, by the same rules as Keycloak.

    def second_factor(self, roles, has_phone):
        """'asked', 'set up' or 'skipped' for a person who has just typed the right password."""
        answers = []

        def matches(item):
            config = self.configs[item["config_id"]]["config"] if item.get("config_id") else {}
            if item["provider"] == "conditional-user-configured":
                return has_phone
            if item["provider"] == "conditional-user-role":
                assert config["condUserRole"] in self.roles
                return (config["condUserRole"] in roles) != (config.get("negate") == "true")
            return True  # conditional-credential: nobody here signed in with a passkey

        def is_condition(item):
            return item.get("provider", "").startswith("conditional-")

        def walk(alias):
            items = [item for item in self.flows[alias]["items"] if item["requirement"] != "DISABLED"]
            steps = [item for item in items if not is_condition(item)]
            required = [item for item in steps if item["requirement"] in ("REQUIRED", "CONDITIONAL")]
            for item in required or steps:
                if item["requirement"] == "CONDITIONAL":
                    inner = self.flows[item["flow"]]["items"]
                    conditions = [i for i in inner if is_condition(i) and i["requirement"] == "REQUIRED"]
                    if not conditions or not all(matches(i) for i in conditions):
                        continue
                if "flow" in item:
                    walk(item["flow"])
                elif item["provider"] == "auth-otp-form":
                    if has_phone:
                        answers.append("asked")
                    elif item["requirement"] == "REQUIRED":
                        answers.append("set up")
                    else:
                        raise AssertionError("Keycloak would stop here with an error")

        top = self.flows[self.rep["browserFlow"]]["items"]
        walk(next(item["flow"] for item in top if item.get("flow", "").endswith("forms")))
        assert len(answers) <= 1, "the code would be asked twice"
        return answers[0] if answers else "skipped"


class FakeKeycloak:
    """Holds realms and records every request. Unknown requests get 404, like a wrong path on the real server."""

    def __init__(self, port=0, admin_password=ADMIN_PASSWORD):
        self.admin_password = admin_password
        self.count = 0
        self.realms = {}
        self.requests = []
        self.refuse_with = None
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _any(self):
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                fake.handle(self, body)

            do_GET = do_POST = do_PUT = do_DELETE = _any

        self.http = ThreadingHTTPServer(("127.0.0.1", port), Handler)
        self.http.daemon_threads = True
        self.url = f"http://127.0.0.1:{self.http.server_port}"
        threading.Thread(target=self.http.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()

    def close(self):
        self.http.shutdown()
        self.http.server_close()

    def new_id(self):
        self.count += 1
        return f"id{self.count}"

    @property
    def writes(self):
        return [(method, path) for method, path in self.requests if method != "GET" and "/admin/" in path]

    def handle(self, web, body):
        parts = urllib.parse.urlsplit(web.path)
        self.requests.append((web.command, parts.path))
        try:
            status, answer = self.answer(web, parts, body)
        except Refused as error:
            status, answer = error.status, {"error": error.text}
        data = json.dumps(answer).encode() if answer is not None else b""
        web.send_response(status)
        web.send_header("Content-Type", "application/json")
        web.send_header("Content-Length", str(len(data)))
        web.end_headers()
        web.wfile.write(data)

    def answer(self, web, parts, body):
        query = dict(urllib.parse.parse_qsl(parts.query))
        if parts.path == "/realms/master/protocol/openid-connect/token":
            form = dict(urllib.parse.parse_qsl(body.decode()))
            if form.get("password") != self.admin_password:
                raise Refused(401, "invalid_grant")
            return 200, {"access_token": "admin-token", "expires_in": 60}
        if not parts.path.startswith("/admin/realms"):
            raise Refused(404)
        if web.headers.get("Authorization") != "Bearer admin-token":
            raise Refused(401)
        if self.refuse_with:
            raise Refused(self.refuse_with, "no rights")
        data = json.loads(body) if body else None
        path = [urllib.parse.unquote(part) for part in parts.path.split("/")[3:]]
        if not path:
            assert web.command == "POST"
            assert "master" != data["realm"]
            self.realms[data["realm"]] = FakeRealm(self, data)
            return 201, None
        if path[0] not in self.realms:
            raise Refused(404, "Realm not found.")
        return self.admin(self.realms[path[0]], web.command, path[1:], query, data)

    @staticmethod
    def _page(items, query):
        first = int(query.get("first", 0))
        return 200, list(items)[first : first + int(query.get("max", 100000))]

    def admin(self, realm, method, path, query, data):
        match (method, *path):
            case ("GET",):
                return 200, realm.rep
            case ("PUT",):
                # Realm attributes that are not sent back are lost, everything else stays.
                realm.rep = realm.rep | {key: value for key, value in data.items() if value is not None}
                assert {realm.rep["browserFlow"], realm.rep["resetCredentialsFlow"]} <= set(realm.flows)
                return 204, None
            case ("GET", ("events" | "admin-events") as kind):
                return 200, realm.events[kind][: int(query["max"])]
            case ("GET", "client-session-stats"):
                return 200, realm.sessions
            case ("GET", "localization", locale):
                return 200, realm.texts.get(locale, {})
            case ("POST", "localization", locale):
                realm.texts[locale] = realm.texts.get(locale, {}) | data
                return 204, None
            case ("GET", "roles"):
                return self._page(realm.roles.values(), query)
            case ("POST", "roles"):
                realm.add_role(data["name"], data.get("description", ""))
                return 201, None
            case ("GET", "roles", name):
                return 200, realm.roles[name]
            case ("PUT", "roles", name):
                realm.roles[name] = data
                return 204, None
            case ("GET", "groups"):
                return self._page(realm.groups.values(), query)
            case ("POST", "groups"):
                number = self.new_id()
                realm.groups[number] = {"id": number, "name": data["name"], "path": f"/{data['name']}"}
                realm.group_roles[number] = []
                return 201, None
            case ("GET", "groups", number, "role-mappings", "realm"):
                return 200, realm.group_roles[number]
            case ("POST", "groups", number, "role-mappings", "realm"):
                assert all(role["id"] == realm.roles[role["name"]]["id"] for role in data)
                realm.group_roles[number] += data
                return 204, None
            case ("GET", "clients"):
                found = [c for c in realm.clients.values() if query.get("clientId", c["clientId"]) == c["clientId"]]
                return self._page(found, query)
            case ("POST", "clients"):
                realm.add_client(data)
                return 201, None
            case ("GET", "clients", number):
                return 200, realm.clients[number]
            case ("PUT", "clients", number):
                old = realm.clients[number]
                overrides = {k: v for k, v in (data.get("authenticationFlowBindingOverrides") or {}).items() if v}
                realm.clients[number] = old | data | {"authenticationFlowBindingOverrides": overrides}
                return 204, None
            case ("POST", "clients", number, "protocol-mappers", "models"):
                realm.clients[number]["protocolMappers"].append({"id": self.new_id()} | data)
                return 201, None
            case ("PUT", "clients", number, "protocol-mappers", "models", mapper):
                mappers = realm.clients[number]["protocolMappers"]
                mappers[:] = [data if item["id"] == mapper else item for item in mappers]
                return 204, None
            case ("GET", "identity-provider", "instances"):
                return 200, realm.rep.get("identityProviders", [])
            case ("GET", "users"):
                return 200, [u for name, u in realm.users.items() if name == query.get("username", name)]
            case ("POST", "users"):
                return self.add_user(realm, data)
            case ("GET", "authentication", "flows"):
                return 200, [
                    {"alias": alias, "id": f["id"], "builtIn": f["builtIn"], "topLevel": f["topLevel"]}
                    for alias, f in realm.flows.items()
                    if f["topLevel"]
                ]
            case ("POST", "authentication", "flows", alias, "copy"):
                realm.copy_flow(alias, data["newName"])
                return 201, None
            case ("GET", "authentication", "flows", alias, "executions"):
                return 200, realm.executions(alias)
            case ("PUT", "authentication", "flows", _, "executions"):
                assert not any(
                    f["builtIn"] for f in realm.flows.values() if any(i["id"] == data["id"] for i in f["items"])
                ), "the built-in flow must stay as it is"
                realm.item(data["id"])["requirement"] = data["requirement"]
                return 204, None
            case ("POST", "authentication", "flows", alias, "executions", kind):
                flow = realm.flows.get(alias)
                if flow is None or flow["builtIn"]:
                    raise Refused(400, "wrong parent flow")
                item = {"id": self.new_id(), "requirement": "DISABLED"}
                if kind == "flow":
                    if data["alias"] in realm.flows:
                        raise Refused(409)
                    realm.flows[data["alias"]] = realm._flow([])
                    item["flow"] = data["alias"]
                else:
                    item["provider"] = data["provider"]
                flow["items"].append(item)
                return 201, None
            case ("POST", "authentication", "executions", number, "config"):
                realm.item(number)["config_id"] = realm.add_config(data["alias"], data["config"])
                return 201, None
            case ("GET", "authentication", "config", number):
                return 200, realm.configs[number]
            case ("PUT", "authentication", "config", number):
                realm.configs[number] = realm.configs[number] | data
                return 204, None
            case ("GET", "authentication", "required-actions"):
                return 200, list(realm.actions.values())
            case ("GET", "authentication", "required-actions", alias):
                return 200, realm.actions[alias]
            case ("PUT", "authentication", "required-actions", alias):
                assert data["alias"] == alias and data["name"], "a part of the action would erase the rest"
                realm.actions[alias] = data
                return 204, None
        raise Refused(404, "no such path")

    def add_user(self, realm, data):
        realm.users[data["username"]] = {"id": self.new_id()} | data
        return 201, None


@pytest.fixture
def server():
    fake = FakeKeycloak()
    yield fake
    fake.close()


@pytest.fixture
def example():
    return json.loads(EXAMPLE.read_text(encoding="utf-8"))


def writer(server, realm="klinika-demo"):
    return KeycloakAdmin(server.url, realm, username="admin", password=ADMIN_PASSWORD, allow_writes=True)


LOOSEN = keycloak.Allow(loosen=True)


def apply(server, data, allow=LOOSEN):
    """Most tests move between settings, so here the file wins. The tests about strict realms use the command."""
    settings = keycloak.read_settings(data)
    kc = writer(server, settings.realm)
    plan = keycloak.make_plan(kc, settings, allow)
    assert keycloak.carry_out(kc, settings, plan, lambda text: None, allow)
    return server.realms[settings.realm]


def admins_mode(data):
    return data | {"mfa": {"mode": "admins", "admin_role": "administrator"}}


@pytest.fixture
def command(server, tmp_path, monkeypatch, capsys):
    """Runs the command like a person would, and gives (exit code, everything on the screen)."""
    monkeypatch.setenv("IDPACK_KC_PASSWORD", ADMIN_PASSWORD)

    def run(data, *more):
        file = tmp_path / "settings.json"
        file.write_text(data if isinstance(data, str) else json.dumps(data), encoding="utf-8")
        code = keycloak.main(["--settings", str(file), "--url", server.url, "--username", "admin", *more])
        seen = capsys.readouterr()
        return code, seen.out + seen.err

    return run


# --- Plan and apply ----------------------------------------------------------------------------------------------


def test_without_apply_nothing_is_written(server, command, example):
    code, text = command(example)
    assert code == 0
    assert server.writes == []
    assert 'create          realm "klinika-demo"' in text
    assert "Nothing was changed" in text


def test_apply_sets_everything_up_and_the_second_time_changes_nothing(server, command, example):
    code, text = command(example, "--apply", "--yes")
    assert code == 0, text
    assert "Checked: the server now matches" in text
    realm = server.realms["klinika-demo"]
    assert realm.rep["passwordPolicy"] == "length(12) and notUsername and passwordHistory(5)"
    assert realm.rep["bruteForceProtected"] is True
    assert realm.rep["registrationAllowed"] is False
    assert realm.rep["eventsEnabled"] is True and realm.rep["adminEventsEnabled"] is True
    assert realm.rep["eventsExpiration"] == 180 * 86400
    assert realm.rep["attributes"] == {"cibaInterval": "5", "adminEventsExpiration": str(180 * 86400)}
    assert realm.rep["defaultLocale"] == "en"
    assert realm.rep["browserFlow"] == keycloak.FLOW
    assert realm.actions["CONFIGURE_TOTP"]["defaultAction"] is True
    assert realm.texts["sq"]["password"] == "Fjalëkalimi"
    assert realm.client("admin-cli")["directAccessGrantsEnabled"] is False
    groups = {group["name"]: realm.group_roles[number] for number, group in realm.groups.items()}
    assert [role["name"] for role in groups["Mjekët"]] == ["mjek"]
    app = realm.client("kartelat")
    assert app["publicClient"] and app["standardFlowEnabled"]
    assert app["attributes"]["pkce.code.challenge.method"] == "S256"
    assert not (app["directAccessGrantsEnabled"] or app["implicitFlowEnabled"] or app["serviceAccountsEnabled"])

    before = len(server.writes)
    code, text = command(example, "--apply", "--yes")
    assert code == 0
    assert "Nothing to change." in text
    assert len(server.writes) == before


def test_nothing_is_ever_deleted_and_master_is_never_written(server, example):
    apply(server, example)
    apply(server, admins_mode(example))
    assert {method for method, _ in server.writes} <= {"POST", "PUT"}
    assert not any(path.startswith("/admin/realms/master") for _, path in server.writes)


def test_changes_show_old_and_new_value(server, command, example):
    apply(server, example)
    example["sessions"]["idle_minutes"] = 15
    example["password_policy"]["length"] = 14
    before = len(server.writes)
    _, text = command(example)
    assert "session ends when idle for: 30 minutes -> 15 minutes" in text
    assert "change          realm setting, password length: 12 -> 14" in text
    assert len(server.writes) == before


def test_what_is_not_in_the_file_is_left_alone(server, command, example):
    realm = apply(server, example)
    realm.add_role("old-role")
    realm.add_client({"clientId": "old-app", "directAccessGrantsEnabled": True})
    realm.rep["passwordPolicy"] += " and upperCase(1)"
    realm.texts["sq"]["doLogIn"] = "Hyr"
    code, text = command(example, "--apply", "--yes")
    assert code == 0
    assert 'left alone      role "old-role"' in text
    assert 'left alone      application "old-app"' in text
    assert "left alone      password rule: upperCase" in text
    assert realm.texts["sq"]["doLogIn"] == "Hyr"
    assert "upperCase(1)" in realm.rep["passwordPolicy"]


def test_a_loose_application_is_brought_in_line_with_the_switch_and_keeps_its_secret(server, command, example):
    realm = apply(server, example)
    example["applications"][1] |= {"type": "confidential"}
    app = realm.client("faturimi")
    app |= {
        "publicClient": True,
        "redirectUris": ["*"],
        "directAccessGrantsEnabled": True,
        "secret": CLIENT_SECRET,
        "authenticationFlowBindingOverrides": {"browser": "some-flow"},
    }
    app["protocolMappers"] = [{"id": "m1", "name": "own", "protocolMapper": "other", "config": {}}]
    code, text = command(example, "--apply", "--yes", "--allow-loosen")
    assert code == 0, text
    app = realm.client("faturimi")
    assert app["redirectUris"] == ["http://127.0.0.1:8182/callback"]
    assert app["directAccessGrantsEnabled"] is False
    assert app["authenticationFlowBindingOverrides"] == {}
    assert app["secret"] == CLIENT_SECRET
    assert [mapper["name"] for mapper in app["protocolMappers"]] == ["own", "idpack-roles", "idpack-second-factor"]
    assert "addresses after sign-in: * -> http://127.0.0.1:8182/callback" in text
    assert CLIENT_SECRET not in text and ADMIN_PASSWORD not in text


def test_event_types_are_added_only_when_the_server_saves_a_short_list(server, example):
    realm = apply(server, example)
    assert realm.rep["enabledEventTypes"] == []
    realm.rep["enabledEventTypes"] = ["REGISTER"]
    apply(server, example)
    assert set(realm.rep["enabledEventTypes"]) == {"REGISTER", "LOGIN", "LOGIN_ERROR", "LOGOUT"}


def test_confirmation_needs_the_realm_name(server, command, example, monkeypatch):
    monkeypatch.setattr("sys.stdin", type("Terminal", (), {"isatty": lambda self: True})())
    monkeypatch.setattr("builtins.input", lambda prompt: "yes")
    code, text = command(example, "--apply")
    assert code == 1 and "does not match" in text and server.writes == []
    monkeypatch.setattr("builtins.input", lambda prompt: "klinika-demo")
    code, _ = command(example, "--apply")
    assert code == 0 and "klinika-demo" in server.realms


def test_without_a_terminal_apply_needs_yes(server, command, example, monkeypatch):
    monkeypatch.setattr("sys.stdin", None)
    code, text = command(example, "--apply")
    assert code == 1 and "--yes" in text and server.writes == []


def test_wrong_password_and_missing_rights_are_explained(server, command, example, monkeypatch):
    server.refuse_with = 403
    code, text = command(example)
    assert code == 1 and "may not do this" in text
    monkeypatch.setenv("IDPACK_KC_PASSWORD", "wrong-Password-1")
    code, text = command(example)
    assert code == 1 and "refused the sign-in of admin" in text
    assert "wrong-Password-1" not in text


def test_a_server_that_does_not_keep_a_change_is_reported(server, example, monkeypatch):
    settings = keycloak.read_settings(example)
    kc = writer(server)
    plan = keycloak.make_plan(kc, settings)
    real = FakeKeycloak.admin

    def forgetful(self, realm, method, path, query, data):
        if (method, path) == ("PUT", ["authentication", "required-actions", "CONFIGURE_TOTP"]):
            return 204, None
        return real(self, realm, method, path, query, data)

    monkeypatch.setattr(FakeKeycloak, "admin", forgetful)
    lines = []
    assert keycloak.carry_out(kc, settings, plan, lines.append) is False
    assert any("set-up of the phone for new accounts" in line for line in lines)


# --- A realm that is stricter than the file ---------------------------------------------------------------------


def tighten_everything(realm):
    """A realm that is stricter than the example in every setting."""
    realm.rep |= {
        "passwordPolicy": "length(16) and notUsername and passwordHistory(12) and upperCase(1)",
        "permanentLockout": True,
        "failureFactor": 3,
        "waitIncrementSeconds": 300,
        "maxFailureWaitSeconds": 3600,
        "eventsExpiration": 365 * 86400,
        "ssoSessionIdleTimeout": 600,
        "ssoSessionMaxLifespan": 4 * 3600,
        "supportedLocales": ["sq", "en", "it"],
        "attributes": realm.rep["attributes"] | {"adminEventsExpiration": str(730 * 86400)},
    }
    realm.actions["CONFIGURE_TOTP"]["defaultAction"] = True


STRICT_LINES = (
    "password length: 16 (the file says 8)",
    "password must not be the user name: on (the file says off)",
    "earlier passwords that can't be used again: 12 (the file says 0)",
    "lock forever after wrong passwords: on (the file says off)",
    "wrong passwords before a wait: 3 (the file says 5)",
    "wait after that: 5 minutes (the file says 1 minute)",
    "longest wait: 1 hour (the file says 15 minutes)",
    "sign-in events are deleted after: 365 days (the file says 180 days)",
    "admin events are deleted after: 730 days (the file says 180 days)",
    "session ends when idle for: 10 minutes (the file says 30 minutes)",
    "session ends at the latest after: 4 hours (the file says 10 hours)",
    'second factor: a must for everyone (the file says only for the role "administrator")',
)


def test_a_stricter_realm_stays_exactly_as_strict(server, command, example):
    realm = apply(server, example)
    tighten_everything(realm)
    loose = admins_mode(example) | {"password_policy": {"length": 8, "not_username": False, "history": 0}}
    loose["languages"] = ["en"]
    before, writes = copy.deepcopy(realm.rep), len(server.writes)
    code, text = command(loose, "--apply", "--yes")
    assert code == 0 and "Nothing to change." in text
    for line in STRICT_LINES:
        assert re.search(rf"stays stricter\s+(realm setting, )?{re.escape(line)}", text), line
    assert "left alone      language: it" in text and "LOOSENS " not in text
    assert realm.rep == before and len(server.writes) == writes
    assert realm.second_factor({"mjek"}, has_phone=False) == "set up"

    # Something else to change must not carry the looser values along.
    loose["display_name"] = "Klinika e Re"
    code, text = command(loose, "--apply", "--yes")
    assert code == 0 and "and it is stricter where the plan says so" in text
    assert realm.rep == before | {"displayName": "Klinika e Re"}


def test_with_the_switch_the_file_wins_and_every_such_line_is_marked(server, command, example):
    realm = apply(server, example)
    tighten_everything(realm)
    loose = admins_mode(example) | {"password_policy": {"length": 8, "not_username": False, "history": 0}}
    code, text = command(loose, "--allow-loosen")
    assert code == 0
    marked = [line for line in text.splitlines() if line.startswith("  LOOSENS")]
    for label in (
        "password length: 16 -> 8",
        "password must not be the user name: on -> off",
        "earlier passwords that can't be used again: 12 -> 0",
        "lock forever after wrong passwords: on -> off",
        "wrong passwords before a wait: 3 -> 5",
        "wait after that: 5 minutes -> 1 minute",
        "longest wait: 1 hour -> 15 minutes",
        "sign-in events are deleted after: 365 days -> 180 days",
        "admin events are deleted after: 730 days -> 180 days",
        "session ends when idle for: 10 minutes -> 30 minutes",
        "session ends at the latest after: 4 hours -> 10 hours",
        "set-up of the phone for new accounts: on -> off",
        "required -> conditional",
    ):
        assert any(label in line for line in marked), label
    assert "less strict than it is today" in text
    code, _ = command(loose, "--allow-loosen", "--apply", "--yes")
    assert code == 0
    assert realm.rep["passwordPolicy"] == "upperCase(1) and length(8)"
    assert sorted(realm.rep["supportedLocales"]) == ["en", "it", "sq"], "languages are only added"
    assert realm.second_factor({"mjek"}, has_phone=False) == "skipped"


def test_each_stricter_value_is_decided_by_itself(server, command, example):
    realm = apply(server, example)
    realm.rep |= {"failureFactor": 3, "waitIncrementSeconds": 10, "ssoSessionMaxLifespan": 24 * 3600}
    code, _ = command(example, "--apply", "--yes")
    assert code == 0
    assert realm.rep["failureFactor"] == 3
    assert realm.rep["waitIncrementSeconds"] == 60
    assert realm.rep["ssoSessionMaxLifespan"] == 10 * 3600


@pytest.mark.parametrize("saved_now", [True, False])
def test_events_without_a_time_limit_are_kept(server, command, example, saved_now):
    realm = apply(server, example)
    realm.rep |= {"eventsExpiration": 0, "eventsEnabled": saved_now, "adminEventsEnabled": saved_now}
    realm.rep["attributes"].pop("adminEventsExpiration")
    realm.events = {"events": [{"type": "LOGIN"}], "admin-events": [{"operationType": "CREATE"}]}
    code, text = command(example, "--apply", "--yes")
    assert code == 0 and "sign-in events are deleted after: never (the file says 180 days)" in text
    assert realm.rep["eventsExpiration"] == 0 and "adminEventsExpiration" not in realm.rep["attributes"]
    assert realm.rep["eventsEnabled"] is True


def test_a_realm_that_never_saved_events_gets_the_time_limit(server, command, example):
    realm = apply(server, example)
    realm.rep |= {"eventsExpiration": 0, "eventsEnabled": False}
    command(example, "--apply", "--yes")
    assert realm.rep["eventsExpiration"] == 180 * 86400


def test_a_builtin_flow_that_already_asks_everyone_is_not_loosened(server, command, example):
    realm = apply(server, example)
    realm.rep["browserFlow"] = "browser"
    for alias in [alias for alias in realm.flows if alias.startswith(keycloak.FLOW)]:
        del realm.flows[alias]
    realm.configs = {key: value for key, value in realm.configs.items() if not value["alias"].startswith("idpack-br")}
    realm.flows["forms"]["items"][1]["requirement"] = "REQUIRED"
    code_form = realm.flows["Browser - Conditional 2FA"]["items"][2]
    code_form["requirement"] = "REQUIRED"
    code, text = command(admins_mode(example), "--apply", "--yes")
    assert code == 0 and "a must for everyone (the file says only" in text
    assert realm.second_factor({"mjek"}, has_phone=False) == "set up"


def test_another_admin_role_needs_the_switch(server, command, example):
    realm = apply(server, admins_mode(example))
    other = example | {"mfa": {"mode": "admins", "admin_role": "mjek"}}
    code, text = command(other, "--apply", "--yes")
    assert code == 1 and "would lose it" in text and "--allow-loosen" in text
    assert realm.second_factor({"administrator"}, has_phone=False) == "set up"
    code, text = command(other, "--apply", "--yes", "--allow-loosen")
    assert code == 0 and "condUserRole: administrator -> mjek" in text
    assert realm.second_factor({"mjek"}, has_phone=False) == "set up"


def test_an_existing_application_loses_nothing_without_the_switch(server, command, example):
    realm = apply(server, example)
    app = realm.client("faturimi")
    app |= {
        "publicClient": False,
        "standardFlowEnabled": False,
        "secret": CLIENT_SECRET,
        "redirectUris": ["https://faturimi.example.test/*"],
        "webOrigins": ["https://faturimi.example.test"],
        "authenticationFlowBindingOverrides": {"browser": "some-flow"},
        "directAccessGrantsEnabled": True,
    }
    app["attributes"]["post.logout.redirect.uris"] = "https://faturimi.example.test/bye"
    code, text = command(example, "--apply", "--yes")
    assert code == 0, text
    app = realm.client("faturimi")
    assert app["publicClient"] is False and app["standardFlowEnabled"] is False
    assert app["redirectUris"] == ["http://127.0.0.1:8182/callback", "https://faturimi.example.test/*"]
    assert app["webOrigins"] == ["https://faturimi.example.test"]
    assert "https://faturimi.example.test/bye" in app["attributes"]["post.logout.redirect.uris"].split("##")
    assert app["authenticationFlowBindingOverrides"] == {"browser": "some-flow"}
    assert app["directAccessGrantsEnabled"] is False, "tightening still happens"
    assert "public: off (the file says on)" in text
    assert "sends people to an unsafe address, https://faturimi.example.test/*: wildcards" in text
    assert 'application "faturimi" has a sign-in flow of its own' in text
    _, text = command(example, "--allow-loosen")
    for part in ("public: off -> on", "addresses after sign-in", "sign-in flow of its own"):
        assert any(part in line for line in text.splitlines() if line.startswith("  LOOSENS")), part


# --- What the second factor does not cover ------------------------------------------------------------------------


def uncovered(text):
    lines = text.split("Not covered by the second factor:")[-1].splitlines()[1:]
    return [line for line in lines if line.startswith("  - ")]


def test_every_way_around_is_named_after_the_plan_and_after_apply(server, command, example):
    realm = apply(server, example)
    realm.add_client({"clientId": "old-app", "directAccessGrantsEnabled": True})
    realm.add_client({"clientId": "robot", "serviceAccountsEnabled": True})
    realm.add_client({"clientId": "special", "authenticationFlowBindingOverrides": {"browser": "x"}})
    realm.rep["identityProviders"] = [{"alias": "google"}, {"alias": "unused", "enabled": False}]
    realm.rep |= {"resetPasswordAllowed": True, "browserFlow": "browser"}
    realm.sessions = [{"clientId": "kartelat", "active": "3", "offline": "1"}]
    code, text = command(example, "--apply", "--yes")
    assert code == 0 and text.count("Not covered by the second factor:") == 2
    lines = "\n".join(uncovered(text))
    for part in (
        '"old-app" takes passwords itself',
        "without any second factor",
        '"robot" signs in as itself',
        '"special" has a sign-in flow of its own',
        '"google"',
        "signed in right now, until their session ends (at the latest after 10 hours)",
        "offline",
        "master realm",
    ):
        assert part in lines, part
    assert "unused" not in lines and "forgotten" not in lines
    _, text = command(example)
    assert "signed in right now" not in text, "nothing changes now, so nobody is from before"


def test_a_new_realm_names_only_what_applies(server, command, example):
    _, text = command(example, "--apply", "--yes")
    assert uncovered(text) == ["  - administrators in the master realm, which this tool never changes"]
    _, text = command(admins_mode(example) | {"realm": "second"})
    assert 'people without the role "administrator" who have no phone connected: password only' in text


def test_a_forgotten_password_does_not_go_around_the_second_factor(server, example):
    realm = apply(server, example)
    assert realm.rep["resetCredentialsFlow"] == keycloak.RESET_FLOW
    assert not realm.mailbox_is_enough()
    assert realm.rep["resetPasswordAllowed"] is False
    realm.rep["resetCredentialsFlow"] = "reset credentials"
    assert realm.mailbox_is_enough(), "the built-in flow lets a mailbox in"
    apply(server, example)
    assert not realm.mailbox_is_enough()


def test_a_reset_flow_of_the_realm_itself_is_left_alone_and_named(server, command, example):
    realm = apply(server, example)
    realm.copy_flow("reset credentials", "own-reset")
    realm.rep |= {"resetCredentialsFlow": "own-reset", "resetPasswordAllowed": True}
    code, text = command(example, "--apply", "--yes")
    assert code == 0 and realm.rep["resetCredentialsFlow"] == "own-reset"
    assert any('"own-reset"' in line for line in uncovered(text))


def test_admin_cli_is_explained_before_the_confirmation(server, command, example):
    _, text = command(example)
    note = text.split("Before you confirm:")[1].split("Not covered")[0]
    assert "without a second factor" in note
    assert "idpack report --auth-realm klinika-demo --username" in note
    apply(server, example)
    assert "Before you confirm:" not in command(example)[1]


def test_a_sign_in_flow_of_the_realm_itself_is_not_replaced_silently(server, command, example):
    realm = apply(server, example)
    realm.copy_flow("browser", "own-flow")
    realm.rep["browserFlow"] = "own-flow"
    before = len(server.writes)
    code, text = command(example, "--apply", "--yes")
    assert code == 1 and '"own-flow"' in text and "--replace-flow" in text
    assert len(server.writes) == before
    code, text = command(example, "--apply", "--yes", "--replace-flow")
    assert code == 0 and "own-flow -> idpack-browser" in text
    assert "own-flow" in realm.flows


# --- When something breaks ----------------------------------------------------------------------------------------


def test_a_break_half_way_says_what_is_done_and_the_next_run_continues(server, command, example, monkeypatch):
    real = FakeKeycloak.admin

    def breaks(self, realm, method, path, query, data):
        if (method, path) == ("POST", ["groups"]) and data["name"] == "Recepsioni":
            raise Refused(500, "out of luck")
        return real(self, realm, method, path, query, data)

    monkeypatch.setattr(FakeKeycloak, "admin", breaks)
    code, text = command(example, "--apply", "--yes")
    assert code == 1
    assert 'Stopped at: group "Recepsioni"' in text
    done = text.split("Done before that:")[1].split("Run the same command again")[0]
    assert 'realm "klinika-demo"' in done and 'group "Mjekët"' in done and "Recepsioni" not in done
    monkeypatch.setattr(FakeKeycloak, "admin", real)
    code, text = command(example, "--apply", "--yes")
    assert code == 0 and ", 0 stays stricter," in text, "a half-made realm is not taken for a strict one"


@pytest.mark.parametrize("stop_after", range(1, 34, 3))
def test_it_continues_from_wherever_it_stopped(server, command, example, monkeypatch, stop_after):
    data = admins_mode(example)
    real, writes = FakeKeycloak.answer, []

    def breaks(self, web, parts, body):
        if web.command != "GET" and "/admin/" in parts.path:
            writes.append(parts.path)
            if len(writes) == stop_after:
                raise Refused(500, "stopped here")
        return real(self, web, parts, body)

    monkeypatch.setattr(FakeKeycloak, "answer", breaks)
    code, _ = command(data, "--apply", "--yes")
    assert code == 1
    code, text = command(data, "--apply", "--yes")
    assert code == 0, text
    realm = server.realms["klinika-demo"]
    assert realm.second_factor({"administrator"}, has_phone=False) == "set up"
    assert not realm.mailbox_is_enough()


@pytest.mark.parametrize("answer", [b'{"error": "none"}', b"[]", b"null", b"", b"<html>hello</html>"])
def test_another_program_at_the_address_gets_a_clear_line(server, command, example, monkeypatch, answer):
    def other(self, web, body):
        web.send_response(200)
        web.send_header("Content-Length", str(len(answer)))
        web.end_headers()
        web.wfile.write(answer)

    monkeypatch.setattr(FakeKeycloak, "handle", other)
    code, text = command(example)
    assert code == 1 and len(text.strip().splitlines()) == 1 and "answer" in text


# --- The second factor -------------------------------------------------------------------------------------------


def test_everyone_must_have_a_second_factor(server, example):
    realm = apply(server, example)
    assert realm.second_factor({"mjek"}, has_phone=False) == "set up"
    assert realm.second_factor({"mjek"}, has_phone=True) == "asked"


def test_admins_must_have_one_and_others_who_have_one_are_asked(server, example):
    realm = apply(server, admins_mode(example))
    assert realm.second_factor({"administrator"}, has_phone=False) == "set up"
    assert realm.second_factor({"administrator"}, has_phone=True) == "asked"
    assert realm.second_factor({"mjek"}, has_phone=False) == "skipped"
    assert realm.second_factor({"mjek"}, has_phone=True) == "asked"
    assert realm.actions["CONFIGURE_TOTP"]["defaultAction"] is False


def test_the_fake_shows_that_the_builtin_flow_alone_does_not_enforce_it(server, example):
    realm = apply(server, example)
    realm.rep["browserFlow"] = "browser"
    assert realm.second_factor({"mjek"}, has_phone=False) == "skipped"


def test_mode_can_change_both_ways_and_settles(server, example):
    for data in (example, admins_mode(example), example, admins_mode(example)):
        realm = apply(server, data)
        before = len(server.writes)
        apply(server, data)
        assert len(server.writes) == before
        expected = "set up" if data is example else "skipped"
        assert realm.second_factor({"mjek"}, has_phone=False) == expected
        assert realm.second_factor({"administrator"}, has_phone=False) == "set up"


@pytest.mark.parametrize("start_with_admins", [True, False])
def test_people_who_need_a_second_factor_never_get_in_without_it_during_a_change(
    server, example, monkeypatch, start_with_admins
):
    first, then = (admins_mode(example), example) if start_with_admins else (example, admins_mode(example))
    realm = apply(server, first)
    real = FakeKeycloak.admin

    def watched(self, target, method, path, query, data):
        answer = real(self, target, method, path, query, data)
        if method != "GET":
            try:
                assert target.second_factor({"administrator"}, has_phone=False) == "set up"
            except AssertionError as error:
                if "twice" not in str(error):  # asked twice for a moment is safe
                    failures.append((method, path))
        return answer

    failures = []
    monkeypatch.setattr(FakeKeycloak, "admin", watched)
    apply(server, then)
    assert realm.second_factor({"mjek"}, has_phone=False) == ("set up" if start_with_admins else "skipped")
    assert realm.rep["browserFlow"] == keycloak.FLOW
    assert failures == []


def test_a_flow_that_somebody_loosened_is_tightened_again(server, command, example):
    realm = apply(server, example)
    item = next(i for i in realm.flows[f"{keycloak.FLOW} forms"]["items"] if "flow" in i)
    item["requirement"] = "DISABLED"
    assert realm.second_factor({"mjek"}, has_phone=False) == "skipped"
    _, text = command(example, "--apply", "--yes")
    assert "disabled -> required" in text
    assert realm.second_factor({"mjek"}, has_phone=False) == "set up"


def test_the_builtin_flow_stays_as_it_was(server, example):
    realm = apply(server, admins_mode(example))
    now = {alias: flow["items"] for alias, flow in realm.flows.items() if flow["builtIn"]}
    expected = _builtin_browser_flow()
    assert {alias: [item["requirement"] for item in items] for alias, items in now.items()} == {
        alias: [item["requirement"] for item in items] for alias, items in expected.items()
    }


def test_a_flow_with_our_name_that_is_something_else_stops_the_run(server, example):
    realm = apply(server, example)
    realm.flows[keycloak.FLOW]["items"] = [_leaf("auth-cookie", "ALTERNATIVE") | {"id": "x"}]
    with pytest.raises(keycloak.SetupError, match="no longer looks like a copy"):
        keycloak.make_plan(writer(server), keycloak.read_settings(example))


# --- The settings file -------------------------------------------------------------------------------------------


def problems(data):
    with pytest.raises(keycloak.SettingsError) as error:
        keycloak.read_settings(data)
    return "\n".join(error.value.problems)


@pytest.mark.parametrize(
    ("uri", "why"),
    [
        ("https://app.example.com/*", "wildcards"),
        ("*", "wildcards"),
        ("http://app.example.com/callback", "https"),
        ("http://127.0.0.1.example.com/callback", "https"),
        ("http://localhost@evil.example/callback", "https"),
        ("https://user:pw-in-address@app.example.com/", "password in it"),
        ("https://app.example.com/#part", "# part"),
        ("https://app.example.com:port/", "not a valid address"),
        ("javascript:alert(1)", "https://"),
        ("/callback", "https://"),
        ("https://app.example.com/a b", "space"),
    ],
)
@pytest.mark.parametrize("key", ["redirect_uris", "sign_out_uris"])
def test_addresses_that_are_refused(example, uri, why, key):
    example["applications"][0][key] = [uri]
    text = problems(example)
    assert f"applications[1].{key}" in text and why in text
    assert "pw-in-address" not in text


@pytest.mark.parametrize("uri", ["https://a.example/cb", "http://localhost:3000/cb", "http://[::1]:3000/cb"])
def test_addresses_that_are_fine(uri):
    assert keycloak.uri_problem(uri) == ""


@pytest.mark.parametrize(
    "key", ["password", "clientSecret", "client_secret", "adminPassword", "token", "fjalekalimi"]
)
def test_secrets_in_the_file_are_refused_and_not_repeated(server, command, example, key):
    example["applications"][0][key] = "hunter2-hunter2"
    code, text = command(example)
    assert code == 2 and f"applications[1].{key}" in text
    assert "hunter2" not in text
    assert server.requests == [], "the file is checked before any connection"


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"realm": "master"}, "never changes it"),
        ({"realm": "Master"}, "never changes it"),
        ({"realm": "a/b"}, "only letters"),
        ({"realm": ""}, "realm: is empty"),
        ({"mfa": {}}, "mfa.mode: is missing"),
        ({"mfa": {"mode": "off"}}, '"everyone" or "admins"'),
        ({"mfa": {"mode": "admins", "admin_role": "nobody"}}, "one of the roles"),
        ({"password_policy": {"length": 4}}, "between 8 and 128"),
        ({"password_policy": {"length": "12"}}, "a whole number"),
        ({"password_policy": {"length": True}}, "a whole number"),
        ({"languages": ["it"]}, '"sq" and "en"'),
        ({"events": {"retention_days": 0}}, "between 1"),
        ({"sessions": {"idle_minutes": 600, "max_hours": 1}}, "longer than max_hours"),
        ({"registration": True}, "is not a setting that this tool knows"),
        ({"groups": [{"name": "A", "roles": ["ghost"]}]}, '"ghost" is not in the list of roles'),
        ({"roles": [{"name": "mjek"}, {"name": "mjek"}]}, "is there twice"),
        ({"roles": "mjek"}, "must be a list"),
        (
            {"applications": [{"id": "admin-cli", "type": "public", "redirect_uris": ["https://a.example/"]}]},
            "own app",
        ),
        ({"applications": [{"id": "a", "type": "spa", "redirect_uris": ["https://a.example/"]}]}, '"confidential"'),
        ({"applications": [{"id": "a", "type": "public", "redirect_uris": []}]}, "at least one address"),
        (
            {"applications": [{"id": "a", "type": "public", "pkce": False, "redirect_uris": ["https://a.example/"]}]},
            "can't be off",
        ),
    ],
)
def test_mistakes_in_the_file_have_clear_messages(example, change, message):
    assert message in problems(example | change)


def test_files_that_are_not_an_object_or_not_json(command):
    assert "must be an object" in command("[]")[1]
    assert "line 1" in command("{")[1]
    assert '"realm" is there twice' in command('{"realm": "a", "realm": "b"}')[1]


def test_the_password_cannot_be_an_option(command, example):
    with pytest.raises(SystemExit):
        command(example, "--password", "x")


def test_plain_http_to_another_computer_is_refused(command, example, capsys):
    code, text = command(example, "--url", "http://sso.example.com")
    assert code == 2 and "Use https" in text


def test_the_client_for_another_realm_is_refused(server, example):
    with pytest.raises(keycloak.SetupError):
        keycloak.make_plan(writer(server, "master"), keycloak.read_settings(example))
    assert server.requests == []


def test_albanian_texts_fit_the_message_format():
    for key, text in keycloak.LOGIN_TEXTS_SQ.items():
        assert "'" not in text, f"{key}: a plain apostrophe is special in Java texts"
        assert set(re.findall(r"\{.*?\}", text)) <= {"{0}"}


def test_waits_are_written_for_people(command, example):
    text = command(example)[1]
    assert "wait after that: 1 minute\n" in text and "longest wait: 15 minutes\n" in text


def test_policy_text_is_read_the_way_keycloak_writes_it():
    text = "length(12) and notUsername(undefined) and passwordHistory(5)"
    assert keycloak.parse_policy(text) == {"length": "12", "notUsername": "", "passwordHistory": "5"}
    assert keycloak.parse_policy(None) == {}


def test_the_role_of_the_flow_stays_when_only_the_mode_is_read(server, example):
    apply(server, admins_mode(example))
    settings = keycloak.read_settings(admins_mode(example))
    assert not keycloak.make_plan(writer(server), settings).pending


def test_a_read_only_client_makes_the_plan(server, example):
    reader = KeycloakAdmin(server.url, "klinika-demo", username="admin", password=ADMIN_PASSWORD)
    assert keycloak.make_plan(reader, keycloak.read_settings(example)).pending
    with pytest.raises(http.HttpError):
        reader.get()
