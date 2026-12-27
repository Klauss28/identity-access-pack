"""Read accounts, groups, roles and sign-ins from Keycloak or Microsoft Entra ID. Nothing is ever changed.

What a source does not tell is recorded as a gap with its reason, never as "no".
The Entra part follows Microsoft's documentation and is not tested against a real tenant yet.
"""

import re
import sys
import time
import urllib.parse
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from . import http
from .kc import KeycloakAdmin, NoToken

GRAPH = "https://graph.microsoft.com/v1.0"
LOGIN = "https://login.microsoftonline.com"
SCOPES = (
    "User.Read.All",
    "GroupMember.Read.All",
    "Application.Read.All",
    "AuditLog.Read.All",
    "RoleManagement.Read.Directory",
)
UNTESTED = "not tested against a real tenant yet"


class SourceError(RuntimeError):
    """The report cannot be made. The message is one line, for the person at the keyboard."""


@dataclass
class Account:
    id: str
    name: str
    username: str
    enabled: bool = True
    kind: str = "person"  # person, service or guest; the report marks generic names itself
    created: datetime | None = None
    groups: list[str] = field(default_factory=list)
    roles: list[str] = field(default_factory=list)
    apps: list[str] = field(default_factory=list)
    app_via: dict[str, str] = field(default_factory=dict)  # application -> group, when only the group gives it
    admin: bool | None = False
    admin_why: list[tuple[str, str]] = field(default_factory=list)  # (role, group or role it comes through)
    mfa: bool | None = None
    last_sign_in: datetime | None = None  # None without a gap: the source is sure that there is no sign-in
    gaps: dict[str, str] = field(default_factory=dict)  # field -> why the source could not tell
    generic: bool = False


@dataclass
class Directory:
    source: str
    name: str
    now: datetime
    accounts: list[Account] = field(default_factory=list)
    open_apps: list[str] = field(default_factory=list)  # nothing in the source restricts who signs in
    own_rules: list[str] = field(default_factory=list)  # restricted in a way the report cannot read
    limits: list[tuple[str, dict]] = field(default_factory=list)  # (text key, values) for the whole source
    facts: dict = field(default_factory=dict)  # values for the texts of the gaps


def progress(text: str) -> None:
    print(text, file=sys.stderr)


def _attempt(call):
    """Run one read. A lost connection is tried twice; an answer that is not JSON ends the report."""
    for last in (False, True):
        try:
            return call()
        except NoToken as error:
            raise SourceError(str(error)) from None
        except http.HttpError as error:
            if 200 <= error.status < 300:
                raise SourceError("The server's answer is not JSON. Check the address.") from None
            if error.status or last:
                raise


def _unreachable(server: str, error: http.HttpError) -> SourceError:
    reason = str(error).rpartition("failed: ")[2]
    return SourceError(f"Could not reach {urllib.parse.urlsplit(server).netloc}: {reason}")


def _refused(error: http.HttpError) -> str:
    return f"refused:{error.status}"


def _from_ms(value) -> datetime | None:
    return datetime.fromtimestamp(value / 1000, UTC) if value else None


def _from_iso(value) -> datetime | None:
    """Graph writes 2026-01-31T08:15:00Z, sometimes with seven decimals. Year 1 means 'no date'."""
    if not value:
        return None
    moment = datetime.fromisoformat(re.sub(r"\.\d+", "", value).replace("Z", "+00:00"))
    moment = moment if moment.tzinfo else moment.replace(tzinfo=UTC)
    return moment if moment.year > 1 else None


# Keycloak

BUILT_IN_CLIENTS = {
    "account",
    "account-console",
    "admin-cli",
    "broker",
    "realm-management",
    "security-admin-console",
}
NOISE_ROLES = {"offline_access", "uma_authorization"}
SECOND_FACTORS = {"otp", "webauthn", "webauthn-passwordless"}


class _Keycloak:
    def __init__(self, admin: KeycloakAdmin, days: int, now: datetime):
        self.admin = admin
        self.days = days
        self.master = admin.realm == "master"
        self.out = Directory("keycloak", admin.realm, now)
        self.clients: dict[str, dict] = {}
        self._cache: dict[str, object] = {}
        self._sign_in_gap = ""  # set when no sign-in can be read at all
        self._no_event_gap = ""  # set when a missing event proves nothing
        self._event_types: list[str] = []
        self._roles_hidden = ""  # set when Keycloak leaves out roles without saying so

    def get(self, path: str = "", **query):
        return self._ask(lambda: self.admin.get(path, **query))

    def get_all(self, path: str, **query) -> list:
        return self._ask(lambda: list(self.admin.get_all(path, **query)))

    def _ask(self, call):
        try:
            return _attempt(call)
        except http.HttpError as error:
            raise self._fatal(error) from None
        except (KeyError, TypeError):
            raise SourceError("Keycloak's answer has no access token or no list. Check --url and --realm.") from None

    def cached(self, path: str):
        if path not in self._cache:
            try:
                self._cache[path] = self.get(path)
            except http.HttpError as error:
                self._cache[path] = error
        if isinstance(self._cache[path], http.HttpError):
            raise self._cache[path]
        return self._cache[path]

    def _fatal(self, error: http.HttpError) -> Exception:
        """Sign-in problems and a lost server end the report. Anything else is for the caller to note."""
        if error.status == 0:
            return _unreachable(self.admin.base_url, error)
        if "/protocol/openid-connect/token" in str(error):
            if error.status == 404:
                return SourceError("Keycloak does not know this realm or address. Check --url and --realm.")
            return SourceError(
                f"Keycloak refused the sign-in ({error.status}). Check the user name or client, and the password. "
                "An account with a second factor, or with a step still to finish, cannot sign in from here."
            )
        if error.status == 401:
            return SourceError(
                "Keycloak did not accept the session (401). Check --url and --realm. "
                "From Keycloak 26.8 on, a client also needs the client scope kc-admin-api."
            )
        return error

    def read(self) -> Directory:
        realm = {}
        try:
            realm = self.get() or {}
            self.out.name = realm.get("displayName") or self.admin.realm
        except http.HttpError as error:
            if error.status == 404:
                raise SourceError(f"Keycloak has no realm called {self.admin.realm}.") from None
        # Without view-realm Keycloak gives a short answer here, and later leaves out the realm's roles in silence.
        self._roles_hidden = "" if "registrationAllowed" in realm else "realm_hidden"
        try:
            users = self.get_all("users", briefRepresentation="false")
        except http.HttpError as error:
            raise SourceError(
                f"Keycloak refused the list of users ({error.status}). The account needs the role view-users."
            ) from None
        self._read_clients()
        self._read_event_settings()
        progress(f"Reading {len(users)} accounts from Keycloak...")
        for user in users:
            self.out.accounts.append(self._account(user, "person"))
        self._read_service_accounts()
        if not self.out.accounts:
            raise SourceError("Keycloak returned no accounts. Check the realm and the role view-users.")
        self.out.limits.append(("read_only_roles_kc", {}))
        if not self._sign_in_gap:
            self.out.limits.append(("renewals", {}))
        if not self.master:
            self.out.limits.append(("master_admins", {}))
        return self.out

    def _read_clients(self) -> None:
        try:
            self.clients = {client["id"]: client for client in self.get_all("clients")}
        except http.HttpError as error:
            self.out.limits.append(("clients_refused", {"status": error.status}))
        # Without view-clients Keycloak leaves the roles of applications out of every answer and does not say so.
        # The application that holds the administration roles is always there, so its absence tells.
        holder = "master-realm" if self.master else "realm-management"
        if all(client["clientId"] != holder for client in self.clients.values()):
            self._roles_hidden = "clients_hidden"
        for client in self.clients.values():
            signs_in = any(
                client.get(flow)
                for flow in ("standardFlowEnabled", "implicitFlowEnabled", "directAccessGrantsEnabled")
            )
            if self._built_in(client["clientId"]) or not client.get("enabled", True) or client.get("bearerOnly"):
                continue
            if signs_in:
                own = any((client.get("authenticationFlowBindingOverrides") or {}).values())
                (self.out.own_rules if own else self.out.open_apps).append(_client_name(client))

    def _built_in(self, client_id: str) -> bool:
        return client_id in BUILT_IN_CLIENTS or (self.master and client_id.endswith("-realm"))

    def _read_event_settings(self) -> None:
        try:
            settings = self.get("events/config") or {}
        except http.HttpError as error:
            self._sign_in_gap = _refused(error)
            return
        if not settings.get("eventsEnabled"):
            self._sign_in_gap = "events_off"
            return
        self._event_types = settings.get("enabledEventTypes") or []
        kept = settings.get("eventsExpiration") or 0
        if 0 < kept < self.days * 86400:
            self.out.facts["retention"] = kept // 86400
            self.out.limits.append(("events_short", {"retention": kept // 86400}))
            self._no_event_gap = "events_short"
            return
        # A missing event means "not used" only when the saved events really reach that far back.
        edge = (self.out.now - timedelta(days=self.days)).date().isoformat()
        try:
            if not self.get("events", type="LOGIN", dateTo=edge, max=1):
                self._no_event_gap = "events_young"
        except http.HttpError as error:
            self._sign_in_gap = _refused(error)

    def _read_service_accounts(self) -> None:
        failed = 0
        for client in self.clients.values():
            if not client.get("serviceAccountsEnabled"):
                continue
            try:
                user = self.get(f"clients/{client['id']}/service-account-user")
            except http.HttpError:
                failed += 1
                continue
            self.out.accounts.append(self._account(user, "service", client))
        if failed:
            self.out.limits.append(("service_refused", {"n": failed}))

    def _account(self, user: dict, kind: str, client: dict | None = None) -> Account:
        name = " ".join(part for part in (user.get("firstName"), user.get("lastName")) if part)
        if client:
            name = _client_name(client)
        account = Account(
            id=user["id"],
            name=name,
            username=user.get("username") or "",
            enabled=bool(user.get("enabled", True)),
            kind=kind,
            created=_from_ms(user.get("createdTimestamp")),
        )
        if client and not client.get("enabled", True):
            account.enabled = False
        self._access(account)
        if kind != "service":
            self._mfa(account)
        self._last_sign_in(account, client)
        return account

    def _access(self, account: Account) -> None:
        """Roles given directly, by groups and their parent groups, and by roles that contain other roles."""
        gap = self._roles_hidden
        origins = [("", f"users/{account.id}/role-mappings")]
        try:
            groups = self.get_all(f"users/{account.id}/groups")
            account.groups = sorted(group.get("path", group["name"]).lstrip("/") for group in groups)
            for group in groups:
                shown = group.get("path", group["name"]).lstrip("/")
                above = group
                while above:
                    origins.append((shown, f"groups/{above['id']}/role-mappings"))
                    above = self._parent(above)
        except http.HttpError as error:
            gap = _refused(error)
            if not account.groups:
                account.gaps["groups"] = gap
        found: dict[tuple[str, str], str] = {}
        for via, path in origins:
            try:
                given = self.cached(path) or {}
                for role in given.get("realmMappings") or []:
                    self._collect(role, "", via, found)
                for client_id, entry in (given.get("clientMappings") or {}).items():
                    for role in entry.get("mappings") or []:
                        self._collect(role, client_id, via, found)
            except http.HttpError as error:
                gap = _refused(error)
        names = {client["clientId"]: _client_name(client) for client in self.clients.values()}
        for (client_id, role), via in sorted(found.items()):
            if self._is_admin_role(client_id, role):
                account.admin = True
                account.admin_why.append((role, via))
            if client_id in ("account", "broker") or role in NOISE_ROLES or role.startswith("default-roles-"):
                continue
            account.roles.append(f"{names.get(client_id, client_id)}: {role}" if client_id else role)
            if client_id and not self._built_in(client_id):
                account.apps.append(names.get(client_id, client_id))
        account.apps = sorted(set(account.apps))
        if gap:
            account.gaps |= {"roles": gap, "apps": gap}
            if not account.admin:
                account.admin = None
                account.gaps["admin"] = gap

    def _parent(self, group: dict) -> dict | None:
        """Newer versions give the parent's id. Older ones only show it in the path."""
        if group.get("parentId"):
            return self.cached(f"groups/{group['parentId']}")
        above = group.get("path", "").rpartition("/")[0]
        return self.cached(f"group-by-path{urllib.parse.quote(above)}") if above else None

    def _collect(self, role: dict, client_id: str, via: str, found: dict) -> None:
        key = (client_id, role["name"])
        if key in found:
            return
        found[key] = via
        # The two full administrator roles contain every other administration role: naming them says it all.
        if not role.get("composite") or role["name"] == "realm-admin" or (self.master and key == ("", "admin")):
            return
        for child in self.cached(f"roles-by-id/{role['id']}/composites") or []:
            inside = ""
            if child.get("clientRole"):
                holder = child["containerId"]
                inside = (self.clients.get(holder) or self.cached(f"clients/{holder}"))["clientId"]
            self._collect(child, inside, via or role["name"], found)

    def _is_admin_role(self, client_id: str, role: str) -> bool:
        if self.master and not client_id:
            return role in ("admin", "create-realm")
        administers = client_id.endswith("-realm") if self.master else client_id == "realm-management"
        return administers and not role.startswith(("view-", "query-"))

    def _mfa(self, account: Account) -> None:
        try:
            credentials = self.get(f"users/{account.id}/credentials") or []
            account.mfa = any(item.get("type") in SECOND_FACTORS for item in credentials)
            if not account.mfa and self.get(f"users/{account.id}/federated-identity"):
                account.mfa = None
                account.gaps["mfa"] = "mfa_elsewhere"
        except http.HttpError as error:
            account.mfa = None
            account.gaps["mfa"] = _refused(error)

    def _last_sign_in(self, account: Account, client: dict | None) -> None:
        kind = "CLIENT_LOGIN" if client else "LOGIN"
        gap = self._sign_in_gap
        if not gap and self._event_types and kind not in self._event_types:
            gap = "events_no_login"
        if not gap:
            who = {"client": client["clientId"]} if client else {"user": account.id}
            try:
                events = self.get("events", type=kind, max=1, **who) or []  # newest first
                account.last_sign_in = max((_from_ms(event["time"]) for event in events), default=None)
                gap = "" if events else self._no_event_gap
            except http.HttpError as error:
                gap = _refused(error)
        if gap:
            account.gaps["last_sign_in"] = gap


def _client_name(client: dict) -> str:
    name = client.get("name") or ""
    return client["clientId"] if not name or name.startswith("${") else name


def read_keycloak(admin: KeycloakAdmin, days: int, now: datetime) -> Directory:
    return _Keycloak(admin, days, now).read()


# Microsoft Entra ID

# Microsoft's built-in directory roles that can only read. Every other directory role counts as administrator.
READER_ROLES = {
    "Attribute Assignment Reader",
    "Attribute Definition Reader",
    "Attribute Log Reader",
    "Directory Readers",
    "Global Reader",
    "Message Center Privacy Reader",
    "Message Center Reader",
    "Reports Reader",
    "Security Reader",
    "Usage Summary Reports Reader",
}


class Graph:
    """GET only. `base` and `sleep` are arguments so that tests can use a server on this computer."""

    def __init__(self, token: str, base: str = GRAPH, sleep=time.sleep):
        self.base = http.check_url(base.rstrip("/"))
        self._token = token
        self._sleep = sleep

    def get(self, url: str):
        for tries_left in range(5, -1, -1):
            try:
                return _attempt(lambda: http.request("GET", url, token=self._token))[0] or {}
            except http.HttpError as error:
                if error.status == 0:
                    raise _unreachable(self.base, error) from None
                if error.status == 401:
                    raise SourceError("Microsoft Graph did not accept the token (401). Sign in again.") from None
                if error.status not in (429, 503, 504) or not tries_left:
                    raise
                wait = str(error.headers.get("Retry-After", ""))
                self._sleep(min(int(wait), 300) if wait.isdigit() else 10)

    def pages(self, path: str, **query):
        """Every item of a list. The next page must be on the same server, because the token goes with it."""
        query = {f"${name}": value for name, value in query.items()}
        url = f"{self.base}/{path}"
        url += "?" + urllib.parse.urlencode(query, safe="$,/", quote_via=urllib.parse.quote) if query else ""
        home, seen = urllib.parse.urlsplit(self.base), set()
        while url:
            link = urllib.parse.urlsplit(url)
            if (link.scheme, link.netloc) != (home.scheme, home.netloc) or url in seen:
                raise SourceError("Microsoft Graph gave a next page that is not valid. Nothing more was read.")
            seen.add(url)
            answer = self.get(url)
            yield from answer.get("value") or []
            url = answer.get("@odata.nextLink")


def device_code_token(tenant: str, client_id: str, *, login: str = LOGIN, sleep=time.sleep, show=print) -> str:
    """The person signs in on Microsoft's own page with a short code. This program never sees the password."""
    root = f"{login}/{urllib.parse.quote(tenant, safe='')}/oauth2/v2.0"
    scope = " ".join(f"https://graph.microsoft.com/{name}" for name in SCOPES)
    form = {
        "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
        "client_id": client_id,
    }
    try:
        start = _attempt(
            lambda: http.request("POST", f"{root}/devicecode", form={"client_id": client_id, "scope": scope})
        )[0]
    except http.HttpError as error:
        if error.status == 0:
            raise _unreachable(login, error) from None
        raise SourceError(
            f"Microsoft refused the sign-in ({error.status}). Check --tenant and --client-id."
        ) from None
    if not isinstance(start, dict) or not {"verification_uri", "user_code", "device_code"} <= start.keys():
        raise SourceError("Microsoft's answer has no sign-in code. Check --tenant.")
    show(f"Open {start['verification_uri']} and type the code {start['user_code']}")
    form["device_code"] = start["device_code"]
    wait, left = int(start.get("interval", 5)), int(start.get("expires_in", 900))
    while left > 0:
        sleep(wait)
        left -= max(wait, 1)
        try:
            answer = _attempt(lambda: http.request("POST", f"{root}/token", form=form))[0]
            if not isinstance(answer, dict) or not answer.get("access_token"):
                raise SourceError("Microsoft's answer has no access token. Run the report again.")
            return answer["access_token"]
        except http.HttpError as error:
            if error.status == 0:
                raise _unreachable(login, error) from None
            reason = re.search(r'"error"\s*:\s*"(\w+)"', str(error))
            reason = reason.group(1) if reason else str(error.status)
            if reason == "slow_down":
                wait += 5
            elif reason == "authorization_declined":
                raise SourceError("The sign-in was declined on Microsoft's page.") from None
            elif reason not in ("authorization_pending", "expired_token"):
                raise SourceError(f"Microsoft refused the sign-in ({reason}).") from None
            elif reason == "expired_token":
                break
    raise SourceError("The code expired before anyone signed in. Run the report again.")


def _entra_users(graph: Graph) -> tuple[list[dict], str]:
    basic = "id,displayName,userPrincipalName,accountEnabled,userType,createdDateTime"
    try:
        return list(graph.pages("users", select=f"{basic},signInActivity", top=500)), ""
    except http.HttpError as error:
        # Graph names the missing licence in its error code. Any other refusal has another reason.
        no_licence = error.status == 403 and "NonPremiumTenant" in str(error)
        gap = "no_p1" if no_licence else f"graph_refused:{error.status}"
    try:
        return list(graph.pages("users", select=basic, top=999)), gap
    except http.HttpError as error:
        raise SourceError(
            f"Microsoft Graph refused the list of users ({error.status}). The permission User.Read.All is needed."
        ) from None


def _optional(call, out: Directory, limit: str):
    """A list the report can do without. Returns (items or None, gap)."""
    try:
        return list(call), ""
    except http.HttpError as error:
        if limit:
            out.limits.append((limit, {"status": error.status}))
        return None, _refused(error)


def _entra_last_sign_in(activity: dict) -> datetime | None:
    """The last successful sign-in. Without one, the last attempt, so that no account looks unused by mistake."""
    success = _from_iso(activity.get("lastSuccessfulSignInDateTime"))
    tries = (activity.get("lastSignInDateTime"), activity.get("lastNonInteractiveSignInDateTime"))
    return success or max(filter(None, map(_from_iso, tries)), default=None)


def read_entra(graph: Graph, now: datetime) -> Directory:
    out = Directory("entra", "Microsoft Entra ID", now)
    users, sign_in_gap = _entra_users(graph)
    if not users:
        raise SourceError("Microsoft Graph returned no accounts.")

    registered, mfa_gap = _optional(
        graph.pages("reports/authenticationMethods/userRegistrationDetails", select="id,isMfaRegistered,isAdmin"),
        out,
        "",
    )
    registered = {row["id"]: row for row in registered or []}

    assignments, role_gap = _optional(
        graph.pages("roleManagement/directory/roleAssignments", expand="principal"), out, ""
    )
    definitions, names_gap = _optional(
        graph.pages("roleManagement/directory/roleDefinitions", select="id,displayName,isBuiltIn"), out, ""
    )
    role_gap = role_gap or names_gap
    role_names = {row["id"]: row["displayName"] for row in definitions or []}
    # A role the client made can have the name of a built-in one and still change things.
    readers = READER_ROLES - {row["displayName"] for row in definitions or [] if row.get("isBuiltIn") is False}
    by_principal: dict[str, list[str]] = {}
    principals: dict[str, dict] = {}
    for row in assignments or []:
        role = role_names.get(row["roleDefinitionId"], row["roleDefinitionId"])
        by_principal.setdefault(row["principalId"], []).append(role)
        principals[row["principalId"]] = row.get("principal") or {}
    kinds = {key: value.get("@odata.type", "").rpartition(".")[2] for key, value in principals.items()}
    people = {user["id"] for user in users}
    to_groups = any(kind != "servicePrincipal" for key, kind in kinds.items() if key not in people)

    progress(f"Reading {len(users)} accounts from Microsoft Entra ID ({UNTESTED})...")
    used_groups = set()
    group_apps: dict[str, tuple[list[dict] | None, str]] = {}
    for user in users:
        username = user.get("userPrincipalName") or ""
        account = Account(
            id=user["id"],
            name=user.get("displayName") or "",
            username=username,
            enabled=user.get("accountEnabled") is not False,
            kind="guest" if user.get("userType") == "Guest" else "person",
            created=_from_iso(user.get("createdDateTime")),
        )
        out.accounts.append(account)

        account.last_sign_in = _entra_last_sign_in(user.get("signInActivity") or {})
        if sign_in_gap:
            account.gaps["last_sign_in"] = sign_in_gap

        row = registered.get(user["id"])
        account.mfa = row.get("isMfaRegistered") if row else None
        if account.mfa is None:
            account.gaps["mfa"] = mfa_gap or "mfa_not_covered"

        member_of, group_gap = _optional(
            graph.pages(f"users/{user['id']}/memberOf", select="id,displayName"), out, ""
        )
        groups = [g for g in member_of or [] if g.get("@odata.type", "#microsoft.graph.group").endswith(".group")]
        account.groups = sorted(group.get("displayName") or group["id"] for group in groups)
        if group_gap:
            account.gaps["groups"] = group_gap

        granted = [(role, "") for role in by_principal.get(user["id"], [])]
        for group in groups:
            if group["id"] in by_principal:
                used_groups.add(group["id"])
                granted += [(role, group.get("displayName") or group["id"]) for role in by_principal[group["id"]]]
        account.roles = sorted({role for role, _ in granted})
        if role_gap or (group_gap and to_groups):
            account.gaps["roles"] = role_gap or group_gap
        _entra_admin(account, granted, row, names_gap, readers)
        _entra_apps(graph, out, account, groups, group_apps)

    unmatched = 0
    for key, roles in by_principal.items():
        if kinds[key] == "servicePrincipal":
            out.accounts.append(_entra_service(principals[key], key, roles, names_gap, readers))
        elif key not in people and key not in used_groups and kinds[key] != "group":
            unmatched += 1
    if unmatched:
        out.limits.append(("roles_unmatched", {"n": unmatched}))
    _entra_open_apps(graph, out)
    out.limits += [
        ("untested", {}),
        ("read_only_roles_entra", {"roles": ", ".join(sorted(readers))}),
        ("pim", {}),
        ("app_permissions", {}),
    ]
    return out


def _entra_apps(graph: Graph, out: Directory, account: Account, groups: list[dict], group_apps: dict) -> None:
    """Applications given to the person or to a group of theirs. `group_apps` keeps what each group gives."""
    names = {group["id"]: group.get("displayName") or group["id"] for group in groups}
    rows, gap = _optional(graph.pages(f"users/{account.id}/appRoleAssignments"), out, "")
    # This list can hold rows of the person's groups too: they name the group as the holder.
    given = [(row, names.get(row.get("principalId"), "")) for row in rows or []]
    for group_id, name in names.items():
        if group_id not in group_apps:
            group_apps[group_id] = _optional(graph.pages(f"groups/{group_id}/appRoleAssignments"), out, "")
        rows, group_gap = group_apps[group_id]
        given += [(row, name) for row in rows or []]
        gap = gap or group_gap
    direct = set()
    for row, via in given:
        app = row.get("resourceDisplayName") or row["resourceId"]
        if via:
            account.app_via.setdefault(app, via)
        else:
            direct.add(app)
    account.app_via = {app: via for app, via in account.app_via.items() if app not in direct}
    account.apps = sorted(direct | account.app_via.keys())
    if gap or "groups" in account.gaps:
        account.gaps["apps"] = gap or account.gaps["groups"]


def _entra_admin(
    account: Account, granted: list[tuple[str, str]], row: dict | None, names_gap: str, readers: set[str]
) -> None:
    if granted and names_gap:
        account.admin = None  # a role without a name can be a harmless one
    else:
        account.admin_why = sorted({(role, via) for role, via in granted if role not in readers})
        account.admin = bool(account.admin_why)
    if not account.admin and not account.roles and row and row.get("isAdmin"):
        account.admin = True
        account.admin_why = [("isAdmin", "")]
    if not account.admin and "roles" in account.gaps and not (row and row.get("isAdmin") is False):
        account.admin = None
    if account.admin is None:
        account.gaps["admin"] = account.gaps.get("roles") or names_gap


def _entra_service(principal: dict, key: str, roles: list[str], names_gap: str, readers: set[str]) -> Account:
    account = Account(
        id=key,
        name=principal.get("displayName") or key,
        username=principal.get("appId") or key,
        enabled=principal.get("accountEnabled") is not False,
        kind="service",
        created=_from_iso(principal.get("createdDateTime")),
        roles=sorted(set(roles)),
    )
    account.gaps = dict.fromkeys(("groups", "apps", "last_sign_in"), "service_not_read")
    _entra_admin(account, [(role, "") for role in roles], None, names_gap, readers)
    return account


def _entra_open_apps(graph: Graph, out: Directory) -> None:
    apps, _ = _optional(
        graph.pages(
            "servicePrincipals",
            filter="tags/any(t:t eq 'WindowsAzureActiveDirectoryIntegratedApp')",
            select="id,displayName,accountEnabled,appRoleAssignmentRequired",
        ),
        out,
        "open_apps_refused",
    )
    for app in apps or []:
        if app.get("accountEnabled") is not False and app.get("appRoleAssignmentRequired") is False:
            out.open_apps.append(app.get("displayName") or app["id"])
