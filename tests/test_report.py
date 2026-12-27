"""The access report: the demo numbers, a fake Keycloak, a fake Microsoft Graph, and what ends up in the files."""

import csv
import json
import re
import threading
import urllib.parse
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from idpack import demo_org, report, sources
from idpack.kc import KeycloakAdmin

ROOT = Path(__file__).resolve().parent.parent
NOW = datetime(2026, 12, 26, 9, 0, tzinfo=UTC)
PASSWORD = "wrong-horse-battery"


def ms(days: int) -> int:
    return int((NOW - timedelta(days=days)).timestamp() * 1000)


def iso(days: int) -> str:
    return (NOW - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")


class Fake:
    """Answers from `routes`: path -> value, or a function of the query. A Refuse value gives an error answer."""

    def __init__(self):
        self.routes, self.seen = {}, []
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def _handle(self):
                size = int(self.headers.get("Content-Length") or 0)
                form = dict(urllib.parse.parse_qsl(self.rfile.read(size).decode()))
                parts = urllib.parse.urlsplit(self.path)
                query = dict(urllib.parse.parse_qsl(parts.query))
                path = urllib.parse.unquote(parts.path)
                fake.seen.append((self.command, path, query, form))
                answer = fake.routes.get(path, Refuse(404))
                if callable(answer):
                    answer = answer(form if self.command == "POST" else query)
                status, headers = 200, {}
                if isinstance(answer, Refuse):
                    status, headers, answer = answer.status, answer.headers, answer.body
                data = answer if isinstance(answer, bytes) else json.dumps(answer).encode()
                self.send_response(status)
                for name, value in headers.items():
                    self.send_header(name, value)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = _handle

            def log_message(self, *args):
                pass

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.httpd.server_port}"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


class Refuse:
    def __init__(self, status, body=None, headers=None):
        self.status, self.body, self.headers = status, body or {"error": "no"}, headers or {}


@pytest.fixture
def fake():
    server = Fake()
    yield server
    writes = [entry[:2] for entry in server.seen if entry[0] != "GET"]
    signing_in = ("/protocol/openid-connect/token", "/oauth2/v2.0/devicecode", "/oauth2/v2.0/token")
    assert all(method == "POST" and path.endswith(signing_in) for method, path in writes), writes
    server.close()


# Keycloak

KC = "/admin/realms/klinika"


def role(name, *, composite=False, client=""):
    return {
        "id": f"r-{name}",
        "name": name,
        "composite": composite,
        "clientRole": bool(client),
        "containerId": client or "realm",
    }


def paged(items):
    return lambda query: items[int(query.get("first", 0)) :][: int(query.get("max", 100))]


def add_people(routes, users):
    for user in users:
        user |= {"enabled": True, "createdTimestamp": ms(400)}
        base = f"{KC}/users/{user['id']}"
        routes[f"{base}/groups"] = []
        routes[f"{base}/role-mappings"] = {"realmMappings": [role("default-roles-klinika", composite=True)]}
        routes[f"{base}/credentials"] = [{"type": "password"}]
        routes[f"{base}/federated-identity"] = []
    routes[f"{KC}/users"] = paged(users)


@pytest.fixture
def keycloak(fake):
    """Ten people. Arta administers through the parent of her group, Beni through a role inside a role."""
    named = [
        ("arta", "Arta", "Hoxha"),
        ("beni", "Beni", "Kola"),
        ("script", "<script>alert(1)</script>", ""),
        ("formula", "=HYPERLINK(1)", ""),
        ("recepsioni", "", ""),
    ]
    users = [
        {"id": f"u-{username}", "username": username, "firstName": first, "lastName": last}
        for username, first, last in named
    ]
    users += [{"id": f"u-{n}", "username": f"p{n}", "firstName": f"Person{n}"} for n in range(5)]
    routes = fake.routes
    add_people(routes, users)
    routes["/realms/master/protocol/openid-connect/token"] = lambda form: (
        Refuse(401, {"error": "invalid_grant"})
        if form["password"] == PASSWORD
        else {"access_token": "t", "expires_in": 600}
    )
    routes[KC] = {"realm": "klinika", "displayName": "Klinika Prova", "registrationAllowed": False}
    routes[f"{KC}/clients"] = paged(
        [
            {"id": "c-rm", "clientId": "realm-management", "bearerOnly": True},
            {"id": "c-acc", "clientId": "account", "name": "${client_account}", "standardFlowEnabled": True},
            {"id": "c-lab", "clientId": "lab", "name": "Laboratori", "standardFlowEnabled": True},
            {
                "id": "c-fat",
                "clientId": "faturimi",
                "standardFlowEnabled": True,
                "authenticationFlowBindingOverrides": {"browser": "flow"},
            },
            {"id": "c-svc", "clientId": "raporti", "serviceAccountsEnabled": True},
        ]
    )
    routes[f"{KC}/clients/c-svc/service-account-user"] = {
        "id": "u-svc",
        "username": "service-account-raporti",
        "enabled": True,
        "createdTimestamp": ms(400),
    }
    routes[f"{KC}/users/u-svc/groups"] = []
    routes[f"{KC}/users/u-svc/role-mappings"] = {
        "clientMappings": {"realm-management": {"mappings": [role("view-users", client="c-rm")]}}
    }
    routes[f"{KC}/roles-by-id/r-default-roles-klinika/composites"] = [
        role("offline_access"),
        role("view-profile", client="c-acc"),
    ]
    routes[f"{KC}/users/u-arta/groups"] = [{"id": "g-sub", "name": "Rrjeti", "path": "/IT/Rrjeti"}]
    routes[f"{KC}/groups/g-sub/role-mappings"] = {}
    routes[f"{KC}/group-by-path/IT"] = {"id": "g-it", "name": "IT", "path": "/IT"}
    routes[f"{KC}/groups/g-it/role-mappings"] = {
        "clientMappings": {"realm-management": {"mappings": [role("realm-admin", composite=True, client="c-rm")]}}
    }
    routes[f"{KC}/users/u-beni/role-mappings"] = {"realmMappings": [role("shef", composite=True)]}
    routes[f"{KC}/roles-by-id/r-shef/composites"] = [
        role("manage-users", client="c-rm"),
        role("rezultatet", client="c-lab"),
    ]
    routes[f"{KC}/users/u-beni/credentials"] = [{"type": "password"}, {"type": "otp"}]
    routes[f"{KC}/users/u-script/federated-identity"] = [{"identityProvider": "google"}]
    routes[f"{KC}/events/config"] = {"eventsEnabled": False}
    return fake


def read_kc(fake, days=90, realm="klinika"):
    admin = KeycloakAdmin(fake.url, realm, username="raporti", password="x")
    directory = sources.read_keycloak(admin, days, NOW)
    return directory, {account.username: account for account in directory.accounts}


def test_keycloak_reads_every_page(keycloak):
    add_people(keycloak.routes, [{"id": f"n{n}", "username": f"n{n}"} for n in range(101)])
    directory, by_name = read_kc(keycloak)
    assert len(directory.accounts) == 102 and "n100" in by_name


def test_keycloak_finds_every_way_to_a_role(keycloak):
    directory, by_name = read_kc(keycloak)
    assert directory.name == "Klinika Prova"
    assert len(directory.accounts) == 11
    arta, beni = by_name["arta"], by_name["beni"]
    assert arta.groups == ["IT/Rrjeti"]
    assert arta.admin is True and arta.admin_why == [("realm-admin", "IT/Rrjeti")]
    assert arta.mfa is False
    assert beni.admin is True and beni.admin_why == [("manage-users", "shef")]
    assert beni.mfa is True and beni.apps == ["Laboratori"]
    assert "Laboratori: rezultatet" in beni.roles
    assert by_name["p1"].roles == [] and by_name["p1"].admin is False
    assert by_name["script"].mfa is None and by_name["script"].gaps["mfa"] == "mfa_elsewhere"
    assert directory.open_apps == ["Laboratori"] and directory.own_rules == ["faturimi"]
    service = by_name["service-account-raporti"]
    assert service.kind == "service" and service.admin is False  # it can only look


def test_keycloak_without_saved_events_says_unknown(keycloak):
    directory, by_name = read_kc(keycloak)
    assert all(account.gaps["last_sign_in"] == "events_off" for account in directory.accounts)
    findings = report.find(directory, 90)
    assert report.key_numbers(findings)["unused"] == (0, 11)
    page = report.render(directory, 90, "en")
    assert '<b class="words">unknown</b>' in page
    assert "saving of events is off" in page
    assert "asnjë hyrje" not in report.render(directory, 90, "sq")


def events(fake, *, kept_days=0, oldest=200, types=()):
    fake.routes[f"{KC}/events/config"] = {
        "eventsEnabled": True,
        "eventsExpiration": kept_days * 86400,
        "enabledEventTypes": list(types),
    }

    def answer(query):
        if "dateTo" in query:
            return [{"time": ms(oldest)}] if oldest >= 90 else []
        last = {"u-arta": 3, "u-beni": 91}.get(query.get("user"))
        return [{"time": ms(last)}] if last else []

    fake.routes[f"{KC}/events"] = answer


def test_keycloak_last_sign_in_from_events(keycloak):
    events(keycloak)
    directory, by_name = read_kc(keycloak)
    assert by_name["arta"].last_sign_in == NOW - timedelta(days=3)
    unused = {name: report.is_unused(account, NOW, 90) for name, account in by_name.items()}
    assert (unused["arta"], unused["beni"], unused["p1"]) == (False, True, True)
    asked = [query for _, path, query, _ in keycloak.seen if path.endswith("/events")]
    assert {"type": "CLIENT_LOGIN", "max": "1", "client": "raporti"} in asked
    assert "only continues an old session" in report.render(directory, 90, "en")


@pytest.mark.parametrize(
    ("settings", "reason", "text"),
    [
        ({"kept_days": 30}, "events_short", "only 30 days"),
        ({"oldest": 10}, "events_young", "do not go back 90 days"),
        ({"types": ["LOGOUT"]}, "events_no_login", "but not sign-ins"),
    ],
)
def test_missing_events_prove_nothing_when_history_is_short(keycloak, settings, reason, text):
    events(keycloak, **settings)
    directory, by_name = read_kc(keycloak)
    assert by_name["p1"].gaps["last_sign_in"] == reason
    assert report.is_unused(by_name["p1"], NOW, 90) is None
    assert text in report.render(directory, 90, "en")
    if reason != "events_no_login":
        assert report.is_unused(by_name["arta"], NOW, 90) is False


@pytest.mark.parametrize(
    ("path", "name", "field"),
    [
        ("/users/u-p/credentials", "p1", "mfa"),
        ("/users/u-p/role-mappings", "p1", "admin"),
        ("/roles-by-id/r-default-roles-klinika/composites", "p1", "roles"),
        ("/events/config", "p1", "last_sign_in"),
    ],
)
def test_keycloak_refusal_on_one_address_is_a_gap_not_a_no(keycloak, path, name, field):
    keycloak.routes[KC + path.replace("u-p", "u-1")] = Refuse(403)
    directory, by_name = read_kc(keycloak)
    account = by_name[name]
    assert account.gaps[field] == "refused:403"
    assert getattr(account, field) in (None, [])
    assert "(answer 403)" in report.render(directory, 90, "en")


def test_keycloak_without_the_client_list(keycloak):
    keycloak.routes[f"{KC}/clients"] = Refuse(403)
    directory, by_name = read_kc(keycloak)
    assert ("clients_refused", {"status": 403}) in directory.limits
    assert by_name["arta"].admin is True
    assert by_name["beni"].admin is None


@pytest.mark.parametrize("clients", [Refuse(403), []])
def test_hidden_application_roles_are_not_a_no(keycloak, clients):
    # A real Keycloak leaves these roles out without an error when the reader has no view-clients.
    keycloak.routes[f"{KC}/clients"] = clients
    keycloak.routes[f"{KC}/groups/g-it/role-mappings"] = {}
    keycloak.routes[f"{KC}/roles-by-id/r-shef/composites"] = []
    keycloak.routes[f"{KC}/roles-by-id/r-default-roles-klinika/composites"] = []
    directory, by_name = read_kc(keycloak)
    assert all(account.admin is None for account in directory.accounts)
    assert by_name["p1"].gaps["admin"] == by_name["p1"].gaps["roles"] == "clients_hidden"
    assert report.key_numbers(report.find(directory, 90))["admins"] == (0, 10)
    assert "needs the role view-clients" in report.render(directory, 90, "en")


@pytest.mark.parametrize("realm", [Refuse(403), {"realm": "klinika"}])
def test_hidden_realm_roles_are_not_a_no(keycloak, realm):
    keycloak.routes[KC] = realm
    for name in ("beni", "1"):
        keycloak.routes[f"{KC}/users/u-{name}/role-mappings"] = {}
    directory, by_name = read_kc(keycloak)
    assert by_name["arta"].admin is True
    assert by_name["beni"].admin is None and by_name["beni"].gaps["admin"] == "realm_hidden"
    assert "needs the role view-realm" in report.render(directory, 90, "en")


def test_partly_read_roles_are_marked(keycloak):
    keycloak.routes[f"{KC}/clients"] = Refuse(403)
    directory, by_name = read_kc(keycloak)
    words = report.Words("en", directory, 90)
    assert words.several(by_name["beni"], "roles") == "shef (there may be more)"
    by_name["p1"].enabled = False
    found = {finding.code: finding for finding in report.find(directory, 90)}
    assert (found["disabled"].accounts, found["disabled"].unknown) == ([], 1)
    assert "disabled accounts with roles or groups" not in report.render(directory, 90, "en")


def test_master_realm_administrators(keycloak):
    keycloak.routes |= {
        path.replace("/realms/klinika", "/realms/master"): answer
        for path, answer in keycloak.routes.items()
        if path.startswith(KC)
    }
    master = "/admin/realms/master"
    keycloak.routes[f"{master}/users/u-1/role-mappings"] = {"realmMappings": [role("admin", composite=True)]}
    keycloak.routes[f"{master}/users/u-2/role-mappings"] = {
        "clientMappings": {"klinika-realm": {"mappings": [role("manage-users", client="c-x")]}}
    }
    directory, by_name = read_kc(keycloak, realm="master")
    assert by_name["p1"].admin_why == [("admin", "")]
    assert by_name["p2"].admin is True and by_name["p2"].apps == []
    assert "master_admins" not in dict(directory.limits)


# From the source to the files


def test_command_with_keycloak_writes_three_safe_files(keycloak, tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("IDPACK_KC_PASSWORD", "a-secret-value")
    (tmp_path / "notes.txt").write_text("mine", "utf-8")
    (tmp_path / "report.html").write_text("old", "utf-8")
    options = ["--source", "keycloak", "--url", keycloak.url, "--realm", "klinika", "--username", "raporti"]
    assert report.main([*options, "--out", str(tmp_path)]) == 0
    assert sorted(path.name for path in tmp_path.iterdir()) == [
        "accounts.csv",
        "findings.csv",
        "notes.txt",
        "report.html",
    ]
    assert (tmp_path / "notes.txt").read_text("utf-8") == "mine"
    html = (tmp_path / "report.html").read_text("utf-8")
    assert "<script" not in html and "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "realm “klinika”" in html
    raw = (tmp_path / "accounts.csv").read_bytes()
    assert raw.startswith(b"\xef\xbb\xbf")
    rows = list(
        csv.reader(
            raw.decode("utf-8-sig").splitlines(),
        )
    )
    assert len(rows) == 12 and {len(row) for row in rows} == {13}
    names = [row[0] for row in rows]
    assert "'=HYPERLINK(1)" in names and "=HYPERLINK(1)" not in names
    shown = capsys.readouterr()
    assert "report.html" in shown.out and "administrators" in shown.out
    assert all("a-secret-value" not in text for text in (shown.out, shown.err, html, raw.decode()))


@pytest.mark.parametrize("start", ["=", "+", "-", "@", "\t"])
def test_cells_that_look_like_a_formula_become_text(start):
    assert report._cell(start + "1") == "'" + start + "1"
    assert report._cell("a" + start) == "a" + start


def run_keycloak(url, monkeypatch, tmp_path, password="x", realm="klinika"):
    monkeypatch.setenv("IDPACK_KC_PASSWORD", password)
    options = ["--source", "keycloak", "--url", url, "--realm", realm, "--username", "raporti"]
    return report.main([*options, "--out", str(tmp_path / "new")])


def one_line(capsys):
    shown = capsys.readouterr()
    assert shown.out == "" and len(shown.err.strip().splitlines()) == 1
    return shown.err


def test_wrong_password_unknown_realm_and_dead_server(keycloak, monkeypatch, tmp_path, capsys):
    assert run_keycloak(keycloak.url, monkeypatch, tmp_path, PASSWORD) == 1
    line = one_line(capsys)
    assert "refused the sign-in (401)" in line and PASSWORD not in line
    assert run_keycloak(keycloak.url, monkeypatch, tmp_path, realm="tjeter") == 1
    assert "no realm called tjeter" in one_line(capsys)
    assert run_keycloak("http://127.0.0.1:9", monkeypatch, tmp_path) == 1
    assert "Could not reach 127.0.0.1:9" in one_line(capsys)
    assert run_keycloak("http://sso.example.test", monkeypatch, tmp_path) == 1
    assert "Use https" in one_line(capsys)
    keycloak.routes["/realms/master/protocol/openid-connect/token"] = b"<html>"
    assert run_keycloak(keycloak.url, monkeypatch, tmp_path) == 1
    assert "not JSON" in one_line(capsys)
    for answer in ({"expires_in": 60}, []):
        keycloak.routes["/realms/master/protocol/openid-connect/token"] = answer
        assert run_keycloak(keycloak.url, monkeypatch, tmp_path) == 1
        assert "no access token" in one_line(capsys)
    assert not (tmp_path / "new").exists()


def test_a_client_without_the_admin_scope_gets_a_hint(keycloak, monkeypatch, tmp_path, capsys):
    keycloak.routes[KC] = Refuse(401)
    assert run_keycloak(keycloak.url, monkeypatch, tmp_path) == 1
    assert "kc-admin-api" in one_line(capsys)


def test_no_user_list_ends_with_the_missing_role(keycloak, monkeypatch, tmp_path, capsys):
    keycloak.routes[f"{KC}/users"] = Refuse(403)
    assert run_keycloak(keycloak.url, monkeypatch, tmp_path) == 1
    assert "view-users" in one_line(capsys)


@pytest.mark.parametrize(
    "options",
    [
        ["--url", "https://sso.example.test"],
        ["--source", "keycloak", "--url", "https://sso.example.test", "--realm", "x"],
        ["--source", "keycloak", "--url", "https://a:b@sso.example.test", "--realm", "x", "--username", "u"],
        ["--source", "entra", "--realm", "x"],
        ["--unused-days", "0"],
    ],
)
def test_options_that_do_not_fit_are_refused(options, capsys):
    with pytest.raises(SystemExit) as stop:
        report.main(options)
    assert stop.value.code == 2
    assert "a:b" not in capsys.readouterr().err


# Microsoft Graph

DETAILS = "/reports/authenticationMethods/userRegistrationDetails"


@pytest.fixture
def graph(fake):
    def person(name, days=400, **more):
        return {
            "id": name,
            "displayName": name.title(),
            "userPrincipalName": f"{name}@klinika.example.test",
            "accountEnabled": True,
            "userType": "Member",
            "createdDateTime": iso(days),
            **more,
        }

    first = [
        person("arta", signInActivity={"lastSignInDateTime": iso(200), "lastSuccessfulSignInDateTime": iso(5)}),
        person("beni", signInActivity={"lastSignInDateTime": iso(120)}),
    ]
    second = [
        person("info"),
        person("dora", accountEnabled=False),
        person("mik", userType="Guest", days=10, userPrincipalName="mik_partner.com#EXT#@k.example.test"),
    ]

    def users(query):
        if "$skiptoken" in query:
            return {"value": second}
        return {"value": first, "@odata.nextLink": f"{fake.url}/users?$skiptoken=2"}

    routes = fake.routes
    routes["/users"] = users
    routes[DETAILS] = {
        "value": [
            {"id": "arta", "isMfaRegistered": True, "isAdmin": True},
            {"id": "beni", "isMfaRegistered": False, "isAdmin": True},
            {"id": "info", "isMfaRegistered": False, "isAdmin": False},
        ]
    }
    group = {"@odata.type": "#microsoft.graph.group", "id": "g-it", "displayName": "IT"}
    robot = {"@odata.type": "#microsoft.graph.servicePrincipal", "id": "sp", "displayName": "Robot", "appId": "app"}
    direct = {"@odata.type": "#microsoft.graph.user", "id": "arta"}
    routes["/roleManagement/directory/roleAssignments"] = {
        "value": [
            {"principalId": "arta", "roleDefinitionId": "global", "principal": direct},
            {"principalId": "g-it", "roleDefinitionId": "users", "principal": group},
            {"principalId": "sp", "roleDefinitionId": "global", "principal": robot},
            {"principalId": "info", "roleDefinitionId": "readers", "principal": {**direct, "id": "info"}},
        ]
    }
    routes["/roleManagement/directory/roleDefinitions"] = {
        "value": [
            {"id": "global", "displayName": "Global Administrator"},
            {"id": "users", "displayName": "User Administrator"},
            {"id": "readers", "displayName": "Directory Readers"},
        ]
    }
    for user in first + second:
        routes[f"/users/{user['id']}/memberOf"] = {"value": []}
        routes[f"/users/{user['id']}/appRoleAssignments"] = {"value": []}
    routes["/groups/g-it/appRoleAssignments"] = {"value": []}
    unit = {"@odata.type": "#microsoft.graph.administrativeUnit", "id": "au", "displayName": "Njësia"}
    routes["/users/beni/memberOf"] = {"value": [group, unit]}
    routes["/users/beni/appRoleAssignments"] = {"value": [{"resourceId": "x", "resourceDisplayName": "Faturimi"}]}
    routes["/servicePrincipals"] = {
        "value": [
            {"id": "1", "displayName": "Intraneti", "accountEnabled": True, "appRoleAssignmentRequired": False},
            {"id": "2", "displayName": "Faturimi", "accountEnabled": True, "appRoleAssignmentRequired": True},
        ]
    }
    return fake


def read_graph(fake, sleep=lambda seconds: None):
    directory = sources.read_entra(sources.Graph("t", fake.url, sleep), NOW)
    return directory, {account.name.lower(): account for account in directory.accounts}


def test_entra_pages_group_roles_and_sign_ins(graph):
    directory, by_name = read_graph(graph)
    assert set(by_name) == {"arta", "beni", "info", "dora", "mik", "robot"}
    assert by_name["arta"].last_sign_in == NOW - timedelta(days=5)
    assert by_name["beni"].admin_why == [("User Administrator", "IT")]
    assert by_name["beni"].groups == ["IT"] and by_name["beni"].apps == ["Faturimi"]
    assert by_name["info"].admin is False and by_name["info"].roles == ["Directory Readers"]
    assert by_name["mik"].kind == "guest"
    assert by_name["robot"].kind == "service" and by_name["robot"].admin is True
    assert by_name["dora"].mfa is None and by_name["dora"].gaps["mfa"] == "mfa_not_covered"
    assert directory.open_apps == ["Intraneti"]
    numbers = report.key_numbers(report.find(directory, 90))
    assert numbers["admins"] == (3, 0) and numbers["admins_no_mfa"] == (1, 0)
    assert numbers["unused"] == (2, 1)  # beni and info; the robot is unknown, the guest is too new
    assert "not tested against a real tenant yet" in report.render(directory, 90, "en")
    asked = next(query for _, path, query, _ in graph.seen if path == "/users")
    assert asked["$top"] == "500" and "signInActivity" in asked["$select"]


def test_entra_applications_through_groups(graph):
    given = [
        {"principalId": "g-it", "resourceId": "y", "resourceDisplayName": "Laboratori"},
        {"principalId": "g-it", "resourceId": "x", "resourceDisplayName": "Faturimi"},
    ]
    graph.routes["/groups/g-it/appRoleAssignments"] = {"value": given}
    graph.routes["/users/info/memberOf"] = graph.routes["/users/beni/memberOf"]
    # The person's own list can repeat what the group gives. That is still the group's.
    graph.routes["/users/info/appRoleAssignments"] = {"value": given}
    directory, by_name = read_graph(graph)
    words = report.Words("en", directory, 90)
    assert words.several(by_name["beni"], "apps") == "Faturimi, Laboratori (through IT)"
    assert words.several(by_name["info"], "apps") == "Faturimi (through IT), Laboratori (through IT)"
    assert words.several(by_name["arta"], "apps") == "none"
    assert "Laboratori (through IT)" in report.render(directory, 90, "en")
    assert [path for _, path, _, _ in graph.seen].count("/groups/g-it/appRoleAssignments") == 1


def test_entra_group_applications_that_cannot_be_read(graph):
    graph.routes["/groups/g-it/appRoleAssignments"] = Refuse(403)
    graph.routes["/users/info/memberOf"] = graph.routes["/users/beni/memberOf"]
    graph.routes["/users/dora/memberOf"] = Refuse(403)
    directory, by_name = read_graph(graph)
    words = report.Words("en", directory, 90)
    assert words.several(by_name["beni"], "apps") == "Faturimi (there may be more)"
    assert words.several(by_name["info"], "apps") == words.several(by_name["dora"], "apps") == "unknown"
    assert words.several(by_name["arta"], "apps") == "none"


def test_entra_roles_that_only_read(graph):
    names = sorted(sources.READER_ROLES)
    assert {"Global Reader", "Security Reader", "Reports Reader", "Message Center Reader"} <= set(names)
    definitions = graph.routes["/roleManagement/directory/roleDefinitions"]["value"]
    definitions += [{"id": name, "displayName": name, "isBuiltIn": True} for name in names]
    rows = graph.routes["/roleManagement/directory/roleAssignments"]["value"]
    rows += [{"principalId": "info", "roleDefinitionId": name, "principal": {}} for name in names]
    directory, by_name = read_graph(graph)
    assert by_name["info"].admin is False
    line = next(why for _, why in report.limit_lines(directory, report.Words("en", directory, 90)) if "Global" in why)
    assert all(name in line for name in names)

    definitions.append({"id": "own", "displayName": "Security Reader", "isBuiltIn": False})
    directory, by_name = read_graph(graph)
    assert by_name["info"].admin_why == [("Security Reader", "")]
    assert "Security Reader" not in dict(directory.limits)["read_only_roles_entra"]["roles"]


def test_guests_without_mfa_are_explained(graph):
    graph.routes[DETAILS]["value"].append({"id": "mik", "isMfaRegistered": False, "isAdmin": False})
    directory, by_name = read_graph(graph)
    words = report.Words("en", directory, 90)
    note = "usually checked by their own organisation"
    assert words.mfa(by_name["mik"]) == f"no ({note})" and words.mfa(by_name["info"]) == "no"
    assert note in words.detail("no_mfa", by_name["mik"])
    assert f'<span class="muted">no</span><small>{note}</small>' in report.render(directory, 90, "en")


@pytest.mark.parametrize(
    ("refusal", "gap", "text"),
    [
        (Refuse(403, {"error": {"code": "Authentication_RequestFromNonPremiumTenantOrB2CTenant"}}), "no_p1", "P1"),
        (Refuse(403), "graph_refused:403", "(answer 403)"),
        (Refuse(400), "graph_refused:400", "(answer 400)"),
        (Refuse(500), "graph_refused:500", "(answer 500)"),
    ],
)
def test_entra_without_sign_ins_names_the_real_reason(graph, refusal, gap, text):
    answer = graph.routes["/users"]
    graph.routes["/users"] = lambda query: refusal if "signInActivity" in query.get("$select", "") else answer(query)
    directory, by_name = read_graph(graph)
    assert len(by_name) == 6
    assert by_name["info"].gaps["last_sign_in"] == gap
    assert report.is_unused(by_name["info"], NOW, 90) is None
    page = report.render(directory, 90, "en")
    assert text in page and ("Entra ID P1" in page) == (gap == "no_p1")


def test_entra_refused_lists_leave_unknowns(graph):
    graph.routes[DETAILS] = graph.routes["/roleManagement/directory/roleAssignments"] = Refuse(403)
    directory, by_name = read_graph(graph)
    assert by_name["arta"].mfa is None and by_name["arta"].admin is None
    numbers = report.key_numbers(report.find(directory, 90))
    assert numbers["admins"] == (0, 4) and numbers["admins_no_mfa"] == (0, 4)
    page = report.render(directory, 90, "en")
    assert page.count('<b class="words">unknown</b>') == 2
    assert "0 administrators" not in page and "are administrators and" not in page


def test_entra_uses_the_registration_report_when_roles_are_refused(graph):
    graph.routes["/roleManagement/directory/roleAssignments"] = Refuse(403)
    directory, by_name = read_graph(graph)
    assert by_name["arta"].admin is True and by_name["info"].admin is False
    assert "marked as administrator by Microsoft" in report.render(directory, 90, "en")


def test_graph_waits_when_asked_to(graph):
    answer, waited = graph.routes[DETAILS], []
    graph.routes[DETAILS] = lambda query: answer if waited else Refuse(429, headers={"Retry-After": "7"})
    _, by_name = read_graph(graph, waited.append)
    assert waited == [7] and by_name["arta"].mfa is True


def test_graph_token_goes_to_no_other_server(graph):
    other = Fake()
    try:
        graph.routes["/users"] = {"value": [], "@odata.nextLink": f"{other.url}/users"}
        with pytest.raises(sources.SourceError):
            read_graph(graph)
        assert other.seen == []
    finally:
        other.close()


def test_graph_refuses_a_bad_token(graph):
    graph.routes["/users"] = Refuse(401)
    with pytest.raises(sources.SourceError, match="did not accept the token"):
        read_graph(graph)


def test_device_code_sign_in(fake):
    answers = [Refuse(400, {"error": "authorization_pending"}), Refuse(400, {"error": "slow_down"})]
    fake.routes["/t/oauth2/v2.0/devicecode"] = {
        "device_code": "long-secret-code",
        "user_code": "ABCD",
        "verification_uri": "https://login.example.test",
        "interval": 5,
        "expires_in": 60,
    }
    fake.routes["/t/oauth2/v2.0/token"] = lambda form: answers.pop(0) if answers else {"access_token": "ok"}
    said, waited = [], []
    assert sources.device_code_token("t", "app", login=fake.url, sleep=waited.append, show=said.append) == "ok"
    assert waited == [5, 5, 10]
    assert "ABCD" in said[0] and "long-secret-code" not in said[0]
    scope = fake.seen[0][3]["scope"].split()
    assert len(scope) == 5 and not any("Write" in name for name in scope)

    fake.routes["/t/oauth2/v2.0/token"] = {"expires_in": 60}
    with pytest.raises(sources.SourceError, match="no access token"):
        sources.device_code_token("t", "app", login=fake.url, sleep=waited.append, show=said.append)

    fake.routes["/t/oauth2/v2.0/token"] = Refuse(400, {"error": "authorization_declined"})
    with pytest.raises(sources.SourceError, match="declined"):
        sources.device_code_token("t", "app", login=fake.url, sleep=waited.append, show=said.append)


# The demo and the texts


@pytest.mark.parametrize("lang", ["sq", "en"])
def test_demo_numbers(lang, tmp_path):
    directory = demo_org.directory()
    findings = report.write(directory, 90, lang, tmp_path)
    numbers = report.key_numbers(findings)
    assert len(directory.accounts) == 40
    assert numbers == {"unused": (9, 0), "admins": (4, 0), "admins_no_mfa": (2, 0), "generic": (3, 0)}
    words = report.Words(lang, directory, 90)
    ours = [(str(count), words(f"tile_{code}", count)) for code, (count, _) in numbers.items()]
    html = (tmp_path / "report.html").read_text("utf-8")
    assert all(f"<b>{value}</b>{label}" in html for value, label in ours)


def test_demo_is_the_default_and_never_changes(tmp_path, capsys):
    assert report.main(["--out", str(tmp_path / "a")]) == 0
    assert report.main(["--out", str(tmp_path / "b")]) == 0
    for name in report.FILES:
        assert (tmp_path / "a" / name).read_bytes() == (tmp_path / "b" / name).read_bytes()
    assert "    9  accounts nobody used for 90 days" in capsys.readouterr().out


@pytest.mark.parametrize(
    ("username", "name", "expected"),
    [
        ("recepsioni", "", True),
        ("recepsioni2@klinika.example.test", "Recepsioni 2", True),
        ("recepsioni.kati2", "Recepsioni Kati 2", True),
        ("user1", "", True),
        ("përdoruesi", "", True),
        ("info", "Arta Hoxha", True),
        ("rec01", "Recepsioni", True),
        ("arta.hoxha", "Arta Hoxha", False),
        ("admin.arta", "Arta Hoxha", False),
        ("arta.kasa", "Arta Kasa", False),
        ("labinot", "Labinot Test", False),
        ("info_partner.com#EXT#@k.example.test", "Info", True),
        ("", "", False),
    ],
)
def test_generic_names(username, name, expected):
    assert report.is_generic(username, name) is expected


def test_more_generic_patterns():
    assert not report.is_generic("dhoma12", "")
    assert report.is_generic("dhoma12", "", ["Dhoma*"])


@pytest.mark.parametrize(
    ("created", "seen", "expected"),
    [(400, 90, True), (400, 89, False), (90, None, True), (89, None, False), (None, None, None)],
)
def test_edge_of_the_unused_period(created, seen, expected):
    days = {"created": created, "last_sign_in": seen}
    moments = {name: None if ago is None else NOW - timedelta(days=ago) for name, ago in days.items()}
    assert report.is_unused(sources.Account("1", "", "x", **moments), NOW, 90) is expected


def test_both_languages_have_the_same_texts():
    def shape(node):
        if isinstance(node, dict):
            return {key: shape(value) for key, value in node.items()}
        if isinstance(node, list):
            return len(node)
        text = " ".join(node) if isinstance(node, tuple) else node
        assert "—" not in text and "–" not in text
        return type(node).__name__, sorted(set(re.findall(r"\{\w+\}", text)))

    assert shape(report.TEXT["sq"]) == shape(report.TEXT["en"])


def test_help_says_what_is_not_tested(capsys):
    with pytest.raises(SystemExit):
        report.main(["--help"])
    assert "not tested against a real tenant yet" in capsys.readouterr().out
    assert "not tested against a real tenant yet" in report.__doc__
    assert "not tested against a real tenant yet" in sources.__doc__
