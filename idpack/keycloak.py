"""Set up a Keycloak realm from one settings file. It shows the plan first and changes something only with --apply.

It never deletes anything itself and never touches the master realm. What is on the server but not in the file is
listed as "left alone". Running it again with the same file changes nothing.

On a realm that is already there it only tightens: where the server is stricter than the file, the server stays as it
is and the plan says "stays stricter". Only --allow-loosen lets the file win there, and the plan marks those lines
with "LOOSENS". One of them can make Keycloak delete old events: a shorter time for keeping them.

How the second factor is enforced: the built-in browser sign-in flow is copied, the copy is changed and then put in
use; the built-in flow stays as it was. In the copy the code from the phone is a required step, so Keycloak makes
a person without one set it up during sign-in, and asks everybody else for it.
"""

import argparse
import json
import re
import sys
import urllib.parse
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from pathlib import Path

from . import http, secret
from .kc import KeycloakAdmin

PASSWORD_ENV = "IDPACK_KC_PASSWORD"  # noqa: S105 - the name of a variable, not a password

FLOW = "idpack-browser"
ADMIN_FLOW = "idpack-admins-second-factor"
OTP_FORM = "auth-otp-form"
PASSWORD_FORM = "auth-username-password-form"  # noqa: S105 - the name of a sign-in step
ROLE_CONDITION = "conditional-user-role"
BUILTIN_FLOW = "browser"

# The built-in flow for a forgotten password signs a person in after the link in the mail, without a second factor,
# and lets a person who has one connect another phone. Our copy ends after the new password: then comes the sign-in.
RESET_FLOW = "idpack-reset"
BUILTIN_RESET_FLOW = "reset credentials"
RESET_MAIL = "reset-credential-email"
RESET_OTP = "reset-otp"
# Conditions that Keycloak itself puts in the second-factor part of the built-in flow.
BUILTIN_CONDITIONS = ("conditional-user-configured", "conditional-credential")
SETUP_ACTION = "CONFIGURE_TOTP"
MFA_REFERENCE = "otp"  # the value an application finds in the "amr" claim

BUILTIN_CLIENTS = {
    "account",
    "account-console",
    "admin-cli",
    "admin-permissions",
    "broker",
    "realm-management",
    "security-admin-console",
}
BUILTIN_ROLES = {"offline_access", "uma_authorization"}
NEEDED_EVENTS = ["LOGIN", "LOGIN_ERROR", "LOGOUT"]

LOCAL_HOSTS = http.LOCAL_HOSTS
SECRET_KEY = re.compile(r"passw|passphrase|secret|credential|token|api_?key|private_?key|fjal[eë]kalim", re.I)
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}")

# Keycloak has no Albanian translation of its sign-in pages, so the ones a person meets are added to the realm.
LOGIN_TEXTS_SQ = {
    "locale_sq": "Shqip",
    "locale_en": "English",
    "doLogIn": "Hyni",
    "doLogout": "Dilni",
    "doSubmit": "Vazhdoni",
    "doContinue": "Vazhdoni",
    "doCancel": "Anuloni",
    "doBack": "Kthehuni",
    "doTryAnotherWay": "Provoni një mënyrë tjetër",
    "loginAccountTitle": "Hyni në llogarinë tuaj",
    "loginTitle": "Hyni te {0}",
    "loginChooseAuthenticator": "Zgjidhni mënyrën e hyrjes",
    "username": "Përdoruesi",
    "usernameOrEmail": "Përdoruesi ose e-maili",
    "password": "Fjalëkalimi",
    "email": "E-maili",
    "rememberMe": "Mbaje mend hyrjen",
    "doForgotPassword": "Keni harruar fjalëkalimin?",
    "showPassword": "Shfaqni fjalëkalimin",
    "hidePassword": "Fshihni fjalëkalimin",
    "requiredFields": "Fusha të detyrueshme",
    "invalidUserMessage": "Përdoruesi ose fjalëkalimi nuk është i saktë.",
    "accountTemporarilyDisabledMessage": "Përdoruesi ose fjalëkalimi nuk është i saktë.",
    "accountPermanentlyDisabledMessage": "Përdoruesi ose fjalëkalimi nuk është i saktë.",
    "invalidUsernameMessage": "Përdoruesi nuk është i saktë.",
    "invalidPasswordMessage": "Fjalëkalimi nuk është i saktë.",
    "missingUsernameMessage": "Shkruani përdoruesin.",
    "missingPasswordMessage": "Shkruani fjalëkalimin.",
    "accountDisabledMessage": "Llogaria është e çaktivizuar. Flisni me administratorin.",
    "loginOtpOneTime": "Kodi nga telefoni",
    "authenticatorCode": "Kodi nga telefoni",
    "invalidTotpMessage": "Kodi nuk është i saktë.",
    "accountTemporarilyDisabledMessageTotp": "Kodi nuk është i saktë.",
    "accountPermanentlyDisabledMessageTotp": "Kodi nuk është i saktë.",
    "missingTotpMessage": "Shkruani kodin nga telefoni.",
    "configureTotpMessage": "Për ta përdorur llogarinë, lidhni telefonin tuaj si faktor të dytë.",
    "loginTotpTitle": "Lidhni telefonin tuaj",
    "loginTotpIntro": "Për të hyrë në këtë llogari ju duhet edhe një kod nga telefoni.",
    "loginTotpStep1": "Instaloni në telefon një nga këto aplikacione:",
    "loginTotpStep2": "Hapni aplikacionin dhe skanoni kodin:",
    "loginTotpStep3": "Shkruani kodin që ju jep aplikacioni dhe shtypni “Vazhdoni”.",
    "loginTotpStep3DeviceName": "Jepini telefonit një emër, që ta njihni më vonë.",
    "loginTotpManualStep2": "Hapni aplikacionin dhe shkruani këtë çelës:",
    "loginTotpManualStep3": "Nëse aplikacioni i kërkon, përdorni këto vlera:",
    "loginTotpUnableToScan": "Nuk e skanoni dot?",
    "loginTotpScanBarcode": "Doni ta skanoni kodin?",
    "loginTotpDeviceName": "Emri i pajisjes",
    "loginTotpType": "Lloji",
    "loginTotpAlgorithm": "Algoritmi",
    "loginTotpDigits": "Shifrat",
    "loginTotpInterval": "Intervali",
    "loginTotp.totp": "Sipas kohës",
    "logoutOtherSessions": "Dilni nga pajisjet e tjera",
    "logoutConfirmTitle": "Dalja",
    "logoutConfirmHeader": "Doni të dilni?",
    "successLogout": "Dolët nga llogaria.",
    "updatePasswordTitle": "Ndryshoni fjalëkalimin",
    "updatePasswordMessage": "Për ta përdorur llogarinë, ndryshoni fjalëkalimin.",
    "passwordNew": "Fjalëkalimi i ri",
    "passwordConfirm": "Përsëritni fjalëkalimin",
    "notMatchPasswordMessage": "Fjalëkalimet nuk përputhen.",
    "loginTimeout": "Kaloi shumë kohë. Hyrja fillon nga e para.",
    "expiredCodeMessage": "Kaloi shumë kohë. Hyni përsëri.",
    "pageExpiredTitle": "Faqja ka skaduar",
    "pageExpiredMsg1": "Për ta filluar hyrjen nga e para",
    "pageExpiredMsg2": "Për ta vazhduar hyrjen",
    "restartLoginTooltip": "Filloni hyrjen nga e para",
    "alreadyLoggedIn": "Keni hyrë tashmë.",
    "errorTitle": "Diçka nuk shkoi mirë",
    "backToApplication": "« Kthehuni tek aplikacioni",
}


# --- The settings file -------------------------------------------------------------------------------------------


class SettingsError(ValueError):
    def __init__(self, problems: list[str]):
        super().__init__("\n".join(problems))
        self.problems = problems


class SetupError(RuntimeError):
    """The server is not in a state that this tool can work with. The message says what to do."""


@dataclass(frozen=True)
class Role:
    name: str
    description: str = ""


@dataclass(frozen=True)
class Group:
    name: str
    roles: tuple[str, ...] = ()


@dataclass(frozen=True)
class App:
    id: str
    name: str
    public: bool
    redirect_uris: tuple[str, ...]
    sign_out_uris: tuple[str, ...] = ()
    home_url: str = ""
    pkce: bool = True
    send_roles: bool = False
    send_mfa: bool = False


@dataclass(frozen=True)
class Settings:
    realm: str
    display_name: str
    languages: tuple[str, ...]
    password_length: int
    password_not_username: bool
    password_history: int
    failures: int
    wait_seconds: int
    max_wait_seconds: int
    retention_days: int
    idle_minutes: int
    max_hours: int
    mfa: str
    admin_role: str
    roles: tuple[Role, ...] = ()
    groups: tuple[Group, ...] = ()
    apps: tuple[App, ...] = ()


class _Reader:
    """Reads one object of the file, notes every problem with its place, and refuses keys nobody knows."""

    def __init__(self, data, where: str, problems: list[str]):
        self.where = where
        self.problems = problems
        if not isinstance(data, dict):
            self.problem("", "must be an object { }")
            data = {}
        self.data = dict(data)

    def problem(self, key: str, text: str) -> None:
        place = ".".join(part for part in (self.where, key) if part) or "the file"
        self.problems.append(f"{place}: {text}")

    def take(self, key: str, kind: type, default=None, *, required: bool = False):
        if key not in self.data:
            if required:
                self.problem(key, "is missing")
            return default
        value = self.data.pop(key)
        if not isinstance(value, kind) or (kind is int and isinstance(value, bool)):
            names = {
                str: "a text",
                int: "a whole number",
                bool: "true or false",
                list: "a list [ ]",
                dict: "an object",
            }
            self.problem(key, f"must be {names[kind]}")
            return default
        return value

    def number(self, key: str, default: int, low: int, high: int) -> int:
        value = self.take(key, int, default)
        if not low <= value <= high:
            self.problem(key, f"must be between {low} and {high}, not {value}")
        return value

    def text(self, key: str, default: str = "", *, required: bool = False) -> str:
        value = self.take(key, str, default, required=required)
        if (
            required
            and isinstance(value, str)
            and not value.strip()
            and not any(line.startswith(f"{self.where}.{key}".strip(".")) for line in self.problems)
        ):
            self.problem(key, "is empty")
        if any(ord(char) < 32 for char in value):
            self.problem(key, "has a line break or another control character")
        return value.strip()

    def texts(self, key: str) -> tuple[str, ...]:
        values = self.take(key, list, [])
        good = [value for value in values if isinstance(value, str) and value.strip()]
        if len(good) != len(values):
            self.problem(key, "must be a list of texts")
        if len(set(good)) != len(good):
            self.problem(key, "has the same value twice")
        return tuple(good)

    def part(self, key: str) -> "_Reader":
        return _Reader(self.data.pop(key, {}), f"{self.where}.{key}".strip("."), self.problems)

    def parts(self, key: str) -> list["_Reader"]:
        items = self.take(key, list, [])
        return [
            _Reader(item, f"{self.where}.{key}[{n}]".strip("."), self.problems) for n, item in enumerate(items, 1)
        ]

    def end(self) -> None:
        for key in self.data:
            if not SECRET_KEY.search(key):  # those have their own message
                self.problem(key, "is not a setting that this tool knows")


def _find_secrets(value, where: str, problems: list[str]) -> None:
    """A settings file is copied and mailed around, so it must not hold anything secret. The value is not shown."""
    if isinstance(value, dict):
        for key, inner in value.items():
            place = f"{where}.{key}".strip(".")
            if key != "password_policy" and SECRET_KEY.search(key):
                problems.append(f"{place}: passwords and secrets do not belong in this file; take it out")
            else:
                _find_secrets(inner, place, problems)
    elif isinstance(value, list):
        for number, inner in enumerate(value, 1):
            _find_secrets(inner, f"{where}[{number}]", problems)


def uri_problem(uri: str) -> str:
    """Why this address can't be used after sign-in, or an empty text when it is fine."""
    if "*" in uri:
        return "wildcards are not allowed; write each address in full"
    if any(char.isspace() or ord(char) < 32 for char in uri) or "\\" in uri:
        return "has a space or a character that does not belong in an address"
    try:
        parts = urllib.parse.urlsplit(uri)
        host, _ = parts.hostname, parts.port
    except ValueError:
        return "is not a valid address"
    if not host or parts.scheme not in ("http", "https"):
        return "must be a full address that starts with https://"
    if parts.scheme == "http" and host not in LOCAL_HOSTS:
        return "must use https (plain http is only for localhost)"
    if parts.username is not None or parts.password is not None:
        return "must not have a user name or a password in it"
    if "#" in uri:
        return "must not have a # part"
    return ""


def _without_login(uri: str) -> str:
    """The address for a message, without the user name and password that somebody may have put in it."""
    return re.sub(r"//[^/?#]*@", "//", uri)


def _read_app(reader: _Reader) -> App:
    client_id = reader.text("id", required=True)
    if client_id and not NAME.fullmatch(client_id):
        reader.problem("id", "may have only letters, digits, - and _")
    if client_id.lower() in BUILTIN_CLIENTS:
        reader.problem("id", f'"{client_id}" is one of Keycloak\'s own applications')
    kind = reader.text("type", required=True)
    if kind and kind not in ("public", "confidential"):
        reader.problem("type", 'must be "public" or "confidential"')
    public = kind == "public"
    addresses = {}
    for key in ("redirect_uris", "sign_out_uris"):
        addresses[key] = reader.texts(key)
        for uri in addresses[key]:
            if why := uri_problem(uri):
                reader.problem(key, f"{_without_login(uri)}: {why}")
    if not addresses["redirect_uris"]:
        reader.problem("redirect_uris", "needs at least one address")
    home = reader.text("home_url")
    if home and (why := uri_problem(home)):
        reader.problem("home_url", f"{_without_login(home)}: {why}")
    pkce = reader.take("pkce", bool, public)
    if public and not pkce:
        reader.problem("pkce", "can't be off for a public application")
    app = App(
        id=client_id,
        name=reader.text("name", client_id),
        public=public,
        redirect_uris=addresses["redirect_uris"],
        sign_out_uris=addresses["sign_out_uris"],
        home_url=home,
        pkce=pkce,
        send_roles=reader.take("send_roles", bool, False),
        send_mfa=reader.take("send_mfa", bool, False),
    )
    reader.end()
    return app


def _no_repeats(names: list[str], where: str, problems: list[str]) -> None:
    for name in sorted({name for name in names if name and names.count(name) > 1}):
        problems.append(f'{where}: "{name}" is there twice')


def read_settings(data) -> Settings:
    """Check the whole file and return the settings, or raise SettingsError with every problem found."""
    problems: list[str] = []
    _find_secrets(data, "", problems)
    top = _Reader(data, "", problems)

    realm = top.text("realm", required=True)
    if realm and not NAME.fullmatch(realm):
        top.problem("realm", "may have only letters, digits, - and _ (up to 64)")
    if realm.lower() == "master":
        top.problem("realm", "the master realm is Keycloak's own; this tool never changes it")
    display_name = top.text("display_name", realm)

    languages = top.texts("languages") or ("en", "sq")
    if set(languages) - {"sq", "en"}:
        top.problem("languages", 'can be "sq" and "en"; the first one is the default')

    policy = top.part("password_policy")
    length = policy.number("length", 12, 8, 128)
    not_username = policy.take("not_username", bool, True)
    history = policy.number("history", 5, 0, 24)
    policy.end()

    brute = top.part("brute_force")
    failures = brute.number("failures", 5, 2, 100)
    wait = brute.number("wait_seconds", 60, 1, 86400)
    max_wait = brute.number("max_wait_seconds", 900, 1, 86400)
    if max_wait < wait:
        brute.problem("max_wait_seconds", "is shorter than wait_seconds")
    brute.end()

    events = top.part("events")
    retention = events.number("retention_days", 180, 1, 3650)
    events.end()

    sessions = top.part("sessions")
    idle = sessions.number("idle_minutes", 30, 1, 60 * 24 * 30)
    hours = sessions.number("max_hours", 10, 1, 24 * 90)
    if idle > hours * 60:
        sessions.problem("idle_minutes", "is longer than max_hours")
    sessions.end()

    roles = []
    for reader in top.parts("roles"):
        role = Role(reader.text("name", required=True), reader.text("description"))
        if role.name and not NAME.fullmatch(role.name):
            reader.problem("name", "may have only letters, digits, - and _")
        if role.name in BUILTIN_ROLES or role.name.startswith("default-roles-"):
            reader.problem("name", f'"{role.name}" is one of Keycloak\'s own roles')
        reader.end()
        roles.append(role)
    role_names = [role.name for role in roles]
    _no_repeats(role_names, "roles", problems)

    groups = []
    for reader in top.parts("groups"):
        group = Group(reader.text("name", required=True), reader.texts("roles"))
        if "/" in group.name:
            reader.problem("name", "must not have a / in it")
        for name in group.roles:
            if name not in role_names:
                reader.problem("roles", f'"{name}" is not in the list of roles')
        reader.end()
        groups.append(group)
    _no_repeats([group.name for group in groups], "groups", problems)

    mfa = top.part("mfa")
    mode = mfa.text("mode", required=True)
    if mode and mode not in ("everyone", "admins"):
        mfa.problem("mode", 'must be "everyone" or "admins"')
    admin_role = mfa.text("admin_role")
    if mode == "admins" and admin_role not in role_names:
        mfa.problem("admin_role", "must be one of the roles in this file")
    if mode == "everyone" and admin_role:
        mfa.problem("admin_role", 'goes only with the mode "admins"')
    mfa.end()

    apps = [_read_app(reader) for reader in top.parts("applications")]
    _no_repeats([app.id for app in apps], "applications", problems)
    top.end()

    if problems:
        raise SettingsError(list(dict.fromkeys(problems)))
    return Settings(
        realm=realm,
        display_name=display_name,
        languages=languages,
        password_length=length,
        password_not_username=not_username,
        password_history=history,
        failures=failures,
        wait_seconds=wait,
        max_wait_seconds=max_wait,
        retention_days=retention,
        idle_minutes=idle,
        max_hours=hours,
        mfa=mode,
        admin_role=admin_role,
        roles=tuple(roles),
        groups=tuple(groups),
        apps=tuple(apps),
    )


def _no_double_keys(pairs: list[tuple]) -> dict:
    result = dict(pairs)
    if len(result) != len(pairs):
        names = [key for key, _ in pairs]
        double = sorted({name for name in names if names.count(name) > 1})
        raise SettingsError([f'"{name}" is there twice in the same object' for name in double])
    return result


def load_json(path: str | Path) -> dict:
    try:
        text = Path(path).read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError) as error:
        reason = getattr(error, "strerror", None) or "it is not a UTF-8 text file"
        raise SettingsError([f"{path} can't be read: {reason}"]) from None
    try:
        return json.loads(text, object_pairs_hook=_no_double_keys)
    except json.JSONDecodeError as error:
        raise SettingsError([f"{path} is not valid JSON: line {error.lineno}, {error.msg}"]) from None


# --- The plan ----------------------------------------------------------------------------------------------------

CREATE, CHANGE, LOOSENS = "create", "change", "LOOSENS"
SAME, STRICTER, ALONE = "unchanged", "stays stricter", "left alone"
PENDING = (CREATE, CHANGE, LOOSENS)
STATES = (CREATE, CHANGE, LOOSENS, SAME, STRICTER, ALONE)


@dataclass(frozen=True)
class Allow:
    """What only a person can decide, with a switch on the command line."""

    loosen: bool = False
    replace_flow: bool = False


@dataclass
class Step:
    """One object on the server: what the plan says about it, and the call that brings it in line."""

    lines: list[tuple[str, str]]
    run: Callable[[KeycloakAdmin], None] | None = None

    @property
    def pending(self) -> bool:
        return any(state in PENDING for state, _ in self.lines)

    @property
    def title(self) -> str:
        return next((text for state, text in self.lines if state in PENDING), self.lines[0][1])


@dataclass
class Plan:
    steps: list[Step] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    uncovered: list[str] = field(default_factory=list)
    open_sessions: list[str] = field(default_factory=list)  # from before this change

    @property
    def pending(self) -> list[Step]:
        return [step for step in self.steps if step.pending]

    def show(self, out: Callable[[str], None]) -> None:
        lines = [line for step in self.steps for line in step.lines]
        for state, text in lines:
            out(f"  {state:<15} {text}")
        counts = {state: sum(1 for found, _ in lines if found == state) for state in STATES}
        out("  " + ", ".join(f"{number} {state}" for state, number in counts.items()))
        if self.notes:
            out("Before you confirm:")
            for text in self.notes:
                out(f"  - {text}")
        self.show_uncovered(out)

    def show_uncovered(self, out: Callable[[str], None]) -> None:
        out("Not covered by the second factor:")
        for text in [*self.open_sessions, *self.uncovered]:
            out(f"  - {text}")


def _quote(text: str) -> str:
    return urllib.parse.quote(text, safe="")


def _change(what: str, old: str, new: str) -> tuple[str, str]:
    return CHANGE, f"{what}: {old} -> {new}"


def _onoff(value) -> str:
    return "on" if value else "off"


def _listed(values) -> str:
    return ", ".join(values) or "none"


# The realm's own settings.


@dataclass(frozen=True)
class _Field:
    """One setting of the realm. `tighter` picks the stricter of two values; without it the file decides."""

    label: str
    old: object  # None when the server has no value
    file: object
    put: Callable[[dict, object], None]
    show: Callable[[object], str] = str
    tighter: Callable[[object, object], object] | None = None

    def decide(self, allow: Allow) -> tuple[object, str]:
        """(value to keep or set, what the plan calls it)"""
        if self.old == self.file:
            return self.old, SAME
        if self.old is None or self.tighter is None or self.tighter(self.old, self.file) == self.file:
            return self.file, CHANGE
        return (self.file, LOOSENS) if allow.loosen else (self.old, STRICTER)

    def line(self, allow: Allow) -> tuple[str, str]:
        _, state = self.decide(allow)
        if state == STRICTER:
            return state, f"realm setting, {self.label}: {self.show(self.old)} (the file says {self.show(self.file)})"
        return state, f"realm setting, {self.label}: {self.show(self.old)} -> {self.show(self.file)}"


def parse_policy(text: str | None) -> dict[str, str]:
    """'length(12) and notUsername' -> {'length': '12', 'notUsername': ''}"""
    policy = {}
    for part in (text or "").split(" and "):
        name, _, value = part.strip().partition("(")
        if name:
            value = value.removesuffix(")").strip()
            policy[name] = "" if value == "undefined" else value
    return policy


def _set_rule(rep: dict, name: str, value) -> None:
    """Change one password rule and leave the others as they are."""
    policy = parse_policy(rep.get("passwordPolicy"))
    policy.pop(name, None)
    if value:
        policy[name] = "" if value is True else str(value)
    rep["passwordPolicy"] = " and ".join(f"{key}({text})" if text else key for key, text in policy.items())


def _number(value) -> int | None:
    """A number the server may give as a text. 0 and nothing both mean: not set."""
    try:
        return int(value or 0) or None
    except ValueError:
        return None


NEVER = 0


def _longer(old: int, new: int) -> int:
    return NEVER if NEVER in (old, new) else max(old, new)


def _seconds(value) -> str:
    if value is None:
        return "not set"
    for size, name in ((86400, "days"), (3600, "hours"), (60, "minutes"), (1, "seconds")):
        if value % size == 0:
            count = value // size
            return f"{count} {name if count != 1 else name[:-1]}"
    return str(value)


@dataclass(frozen=True)
class _Stored:
    """Whether the server already holds events, which a time limit would delete."""

    logins: bool = False
    admin: bool = False


def _stored_events(kc: KeycloakAdmin) -> _Stored:
    return _Stored(bool(kc.get("events", max=1)), bool(kc.get("admin-events", max=1)))


def _realm_fields(s: Settings, realm: dict, stored: _Stored) -> list[_Field]:
    def plain(label: str, key: str, value, show=str, tighter=None, number=False) -> _Field:
        old = _number(realm.get(key)) if number else realm.get(key)
        return _Field(label, old, value, lambda rep, new: rep.update({key: new}), show, tighter)

    def switch(label: str, key: str, value: bool, tighter=None) -> _Field:
        old = bool(realm.get(key))
        return _Field(label, old, value, lambda rep, new: rep.update({key: new}), _onoff, tighter)

    def kept(seconds, saving, has_events: bool) -> int | None:
        """No time limit means that events stay for good, once there are any."""
        return _number(seconds) or (NEVER if saving or has_events else None)

    def deleted_after(value) -> str:
        return "never" if value == NEVER else _seconds(value)

    def put_admin_retention(rep: dict, new) -> None:
        rep["attributes"] = (rep.get("attributes") or {}) | {"adminEventsExpiration": str(new)}

    policy = parse_policy(realm.get("passwordPolicy"))
    attributes = realm.get("attributes") or {}
    retention = s.retention_days * 86400
    locales = realm.get("supportedLocales") or []
    fields = [
        plain("display name", "displayName", s.display_name, lambda v: f'"{v or ""}"'),
        switch("choice of language", "internationalizationEnabled", True),
        _Field(
            "languages",
            sorted(locales),
            sorted({*locales, *s.languages}),
            lambda rep, new: rep.update(supportedLocales=new),
            _listed,
        ),
        plain("default language", "defaultLocale", s.languages[0], lambda v: str(v or "none")),
        switch("self-registration", "registrationAllowed", False),
        _Field(
            "password length",
            _number(policy.get("length")),
            s.password_length,
            lambda rep, new: _set_rule(rep, "length", new),
            lambda v: str(v or "not set"),
            max,
        ),
        _Field(
            "password must not be the user name",
            "notUsername" in policy,
            s.password_not_username,
            lambda rep, new: _set_rule(rep, "notUsername", new),
            _onoff,
            max,
        ),
        _Field(
            "earlier passwords that can't be used again",
            _number(policy.get("passwordHistory")) or 0,
            s.password_history,
            lambda rep, new: _set_rule(rep, "passwordHistory", new),
            str,
            max,
        ),
        switch("protection against password guessing", "bruteForceProtected", True),
        switch("lock forever after wrong passwords", "permanentLockout", False, max),
        plain("wrong passwords before a wait", "failureFactor", s.failures, str, min, number=True),
        plain("wait after that", "waitIncrementSeconds", s.wait_seconds, _seconds, max, number=True),
        plain("longest wait", "maxFailureWaitSeconds", s.max_wait_seconds, _seconds, max, number=True),
        switch("saving of sign-in events", "eventsEnabled", True),
        _Field(
            "sign-in events are deleted after",
            kept(realm.get("eventsExpiration"), realm.get("eventsEnabled"), stored.logins),
            retention,
            lambda rep, new: rep.update(eventsExpiration=new),
            deleted_after,
            _longer,
        ),
        switch("saving of admin events", "adminEventsEnabled", True),
        _Field(
            "admin events are deleted after",
            kept(attributes.get("adminEventsExpiration"), realm.get("adminEventsEnabled"), stored.admin),
            retention,
            put_admin_retention,
            deleted_after,
            _longer,
        ),
        plain("session ends when idle for", "ssoSessionIdleTimeout", s.idle_minutes * 60, _seconds, min, number=True),
        plain(
            "session ends at the latest after",
            "ssoSessionMaxLifespan",
            s.max_hours * 3600,
            _seconds,
            min,
            number=True,
        ),
    ]
    # An empty list means that Keycloak saves its default set, which has these.
    saved = realm.get("enabledEventTypes") or []
    if saved and (missing := [name for name in NEEDED_EVENTS if name not in saved]):
        fields.append(
            _Field(
                "event types that are saved",
                saved,
                [*saved, *missing],
                lambda rep, new: rep.update(enabledEventTypes=new),
                _listed,
            )
        )
    return fields


def _write_realm(kc: KeycloakAdmin, edit: Callable[[dict], None]) -> None:
    """Read the whole realm, change what is ours and send all of it back, the way the admin console does.

    A realm sent back in part would lose the attributes that are not in the message.
    """
    realm = kc.get()
    edit(realm)
    kc.write("PUT", "", realm)


def _realm_step(kc: KeycloakAdmin, s: Settings, realm: dict | None, allow: Allow) -> Step:
    if realm is None:
        fields = _realm_fields(s, {}, _Stored())

        def create(kc: KeycloakAdmin) -> None:
            # All in one message: a realm that was made only half would look like one with settings of its own.
            rep = {"realm": s.realm, "enabled": True}
            for item in fields:
                item.put(rep, item.file)
            kc.write("POST", "/realms", rep)

        lines = [(CREATE, f'realm "{s.realm}"')]
        return Step(lines + [(CREATE, f"realm setting, {f.label}: {f.show(f.file)}") for f in fields], create)

    stored = _stored_events(kc)

    def run(kc: KeycloakAdmin) -> None:
        def edit(rep: dict) -> None:
            for item in _realm_fields(s, rep, stored):
                value, state = item.decide(allow)
                if state in PENDING:
                    item.put(rep, value)

        _write_realm(kc, edit)

    lines = [item.line(allow) for item in _realm_fields(s, realm, stored)]
    lines = [line for line in lines if line[0] != SAME]
    if not any(state in PENDING for state, _ in lines):
        lines.insert(0, (SAME, f'realm "{s.realm}"'))
    extra = set(parse_policy(realm.get("passwordPolicy"))) - {"length", "notUsername", "passwordHistory"}
    lines += [(ALONE, f"password rule: {name}") for name in sorted(extra)]
    lines += [
        (ALONE, f"language: {name}") for name in sorted(set(realm.get("supportedLocales") or []) - set(s.languages))
    ]
    return Step(lines, run)


def _texts_step(kc: KeycloakAdmin, s: Settings, exists: bool) -> Step | None:
    if "sq" not in s.languages:
        return None
    current = (kc.get("localization/sq") or {}) if exists else {}
    missing = {key: text for key, text in LOGIN_TEXTS_SQ.items() if key not in current}
    lines = []
    if missing:
        lines.append((CREATE, f"Albanian texts for the sign-in pages: {len(missing)}"))
    else:
        lines.append((SAME, "Albanian texts for the sign-in pages"))
    if own := [key for key, text in LOGIN_TEXTS_SQ.items() if current.get(key, text) != text]:
        lines.append((ALONE, f"Albanian texts that somebody changed on the server: {len(own)}"))
    return Step(lines, lambda kc: _send(kc, "POST", "localization/sq", missing))


# Roles and groups.


def _role_steps(kc: KeycloakAdmin, s: Settings, exists: bool) -> list[Step]:
    current = {role["name"]: role for role in kc.get_all("roles")} if exists else {}
    steps = []
    for role in s.roles:
        body = {"name": role.name, "description": role.description}
        old = current.get(role.name)
        if old is None:
            steps.append(
                Step([(CREATE, f'role "{role.name}"')], lambda kc, body=body: _send(kc, "POST", "roles", body))
            )
        elif role.description and (old.get("description") or "") != role.description:
            line = _change(
                f'role "{role.name}", description', f'"{old.get("description") or ""}"', f'"{role.description}"'
            )
            steps.append(Step([line], lambda kc, body=body: _merge(kc, f"roles/{_quote(body['name'])}", body)))
        else:
            steps.append(Step([(SAME, f'role "{role.name}"')]))
    known = {role.name for role in s.roles} | BUILTIN_ROLES
    extra = [name for name in sorted(current) if name not in known and not name.startswith("default-roles-")]
    return steps + [Step([(ALONE, f'role "{name}"')]) for name in extra]


def _send(kc: KeycloakAdmin, method: str, path: str, body) -> None:
    kc.write(method, path, body)


def _merge(kc: KeycloakAdmin, path: str, changes: dict) -> None:
    kc.write("PUT", path, kc.get(path) | changes)


def _find_group(kc: KeycloakAdmin, name: str) -> dict | None:
    return next((group for group in kc.get_all("groups") if group["name"] == name), None)


def _group_steps(kc: KeycloakAdmin, s: Settings, exists: bool) -> list[Step]:
    current = {group["name"]: group for group in kc.get_all("groups")} if exists else {}
    steps = []
    for group in s.groups:
        old = current.get(group.name)
        has = [role["name"] for role in kc.get(f"groups/{old['id']}/role-mappings/realm") or []] if old else []
        missing = [name for name in group.roles if name not in has]
        lines = [(SAME if old else CREATE, f'group "{group.name}"')]
        lines += [(CREATE, f'group "{group.name}" gives the role "{name}"') for name in missing]
        lines += [
            (ALONE, f'group "{group.name}" also gives the role "{name}"') for name in has if name not in group.roles
        ]

        def run(kc: KeycloakAdmin, group=group, missing=missing) -> None:
            found = _find_group(kc, group.name)
            if found is None:
                kc.write("POST", "groups", {"name": group.name})
                found = _find_group(kc, group.name)
            if missing:
                roles = [kc.get(f"roles/{_quote(name)}") for name in missing]
                body = [{"id": role["id"], "name": role["name"]} for role in roles]
                kc.write("POST", f"groups/{found['id']}/role-mappings/realm", body)

        steps.append(Step(lines, run))
    extra = sorted(set(current) - {group.name for group in s.groups})
    return steps + [Step([(ALONE, f'group "{name}"')]) for name in extra]


# The sign-in flow with the second factor.


@dataclass
class _Node:
    """One step of a sign-in flow, with the part of the flow it sits in."""

    data: dict
    parent: "_Node | None"
    children: list["_Node"] = field(default_factory=list)

    @property
    def provider(self) -> str:
        return "" if self.data.get("authenticationFlow") else self.data.get("providerId") or ""

    @property
    def name(self) -> str:
        return self.data.get("displayName") or self.provider

    def child(self, provider: str) -> "_Node | None":
        return next((node for node in self.children if node.provider == provider), None)


def _tree(executions: list[dict]) -> list[_Node]:
    """Keycloak lists a flow from top to bottom with a level for each line; this rebuilds who is inside what."""
    nodes: list[_Node] = []
    path: list[_Node] = []
    for data in executions:
        del path[data.get("level", 0) :]
        node = _Node(data, path[-1] if path else None)
        if node.parent:
            node.parent.children.append(node)
        nodes.append(node)
        path.append(node)
    return nodes


@dataclass
class _FlowParts:
    nodes: list[_Node]
    forms: _Node  # user name, password and what follows
    second: _Node  # the built-in second-factor part, in our copy
    admins: _Node | None  # our own part, only for the mode "admins"


def _flow_parts(executions: list[dict], alias: str = FLOW) -> _FlowParts:
    nodes = _tree(executions)
    admins = next((n for n in nodes if n.data.get("authenticationFlow") and n.name == ADMIN_FLOW), None)
    second = next((n.parent for n in nodes if n.provider == OTP_FORM and n.parent and n.parent is not admins), None)
    forms = second.parent if second else None
    if forms is None or forms.child(PASSWORD_FORM) is None:
        if alias != FLOW:
            raise SetupError(f'The built-in sign-in flow "{alias}" was changed so much that it can\'t be copied.')
        raise SetupError(
            f'The sign-in flow "{FLOW}" no longer looks like a copy of the built-in browser flow, so it was not '
            "changed. Rename it in the admin console (Authentication) and run this again to get a fresh copy."
        )
    return _FlowParts(nodes, forms, second, admins)


@dataclass(frozen=True)
class _Want:
    node: _Node
    requirement: str
    config: dict[str, str] | None = None
    config_name: str = ""


def _flow_wants(s: Settings, parts: _FlowParts) -> list[_Want]:
    """What every step of our flow must be set to, in an order that never leaves the second factor out half-way."""
    everyone = s.mfa == "everyone"
    # The application sees that a code was asked for (claim "amr"), for as long as the session can last.
    reference = {"default.reference.value": MFA_REFERENCE, "default.reference.maxAge": str(s.max_hours * 3600)}
    second, admins = parts.second, parts.admins
    inside = [_Want(second.child(OTP_FORM), "REQUIRED", reference, f"{FLOW}-code")]
    for provider in BUILTIN_CONDITIONS:
        if node := second.child(provider):
            inside.append(_Want(node, "DISABLED" if everyone else "REQUIRED"))
    if node := second.child(ROLE_CONDITION):
        if everyone:
            inside.append(_Want(node, "DISABLED"))
        else:
            config = {"condUserRole": s.admin_role, "negate": "true"}
            inside.append(_Want(node, "REQUIRED", config, f"{FLOW}-not-admins"))
    wants = []
    if admins:
        if everyone:
            wants.append(_Want(admins, "DISABLED"))
        else:
            config = {"condUserRole": s.admin_role, "negate": "false"}
            wants += [
                _Want(admins.child(ROLE_CONDITION), "REQUIRED", config, f"{FLOW}-admins"),
                _Want(admins.child(OTP_FORM), "REQUIRED", reference, f"{FLOW}-admins-code"),
                _Want(admins, "CONDITIONAL"),
            ]
    # In a required part the conditions don't count; in a conditional part without conditions nothing is asked.
    # So for everyone the part becomes required first, and for admins the conditions come first.
    outer = _Want(second, "REQUIRED" if everyone else "CONDITIONAL")
    result = [outer, *inside, *wants] if everyone else [*wants, *inside, outer]
    # Password and forms stay a must. Kerberos would let people in past the second factor.
    result.append(_Want(parts.forms.child(PASSWORD_FORM), "REQUIRED"))
    result += [_Want(node, "DISABLED") for node in parts.nodes if node.provider == "auth-spnego"]
    return [want for want in result if want.node is not None]


def _flow_missing(s: Settings, parts: _FlowParts) -> list[str]:
    """Pieces that the mode "admins" needs and that are not in the flow yet."""
    if s.mfa == "everyone":
        return []
    missing = [] if parts.admins else ["part"]
    for provider in (ROLE_CONDITION, OTP_FORM):
        if not parts.admins or not parts.admins.child(provider):
            missing.append(provider)
    if not parts.second.child(ROLE_CONDITION):
        missing.append("second")
    return missing


def _config_of(kc: KeycloakAdmin, node: _Node) -> dict | None:
    config_id = node.data.get("authenticationConfig")
    return kc.get(f"authentication/config/{_quote(config_id)}") if config_id else None


def _flow_text(s: Settings) -> str:
    who = "everyone" if s.mfa == "everyone" else f'people with the role "{s.admin_role}" and people who have one'
    return f'sign-in flow "{FLOW}": second factor for {who}'


def _executions(kc: KeycloakAdmin, alias: str = FLOW) -> list[dict]:
    return kc.get(f"authentication/flows/{_quote(alias)}/executions")


def _for_everyone(parts: _FlowParts) -> bool:
    code = parts.second.child(OTP_FORM)
    return parts.second.data.get("requirement") == code.data.get("requirement") == "REQUIRED"


def _mode(kc: KeycloakAdmin, s: Settings, realm: dict | None, aliases: list[str], allow: Allow):
    """(settings with the mode that will apply, lines for the plan, whether that is looser than today)"""
    if realm is None or s.mfa == "everyone":
        return s, [], False
    ours = _flow_parts(_executions(kc)) if FLOW in aliases else None
    today = [ours] if ours else []
    if (realm.get("browserFlow") or BUILTIN_FLOW) == BUILTIN_FLOW:
        today.append(_flow_parts(_executions(kc, BUILTIN_FLOW), BUILTIN_FLOW))
    if any(_for_everyone(parts) for parts in today):
        if allow.loosen:
            return s, [], True
        line = f'second factor: a must for everyone (the file says only for the role "{s.admin_role}")'
        return replace(s, mfa="everyone", admin_role=""), [(STRICTER, line)], False
    if ours and ours.admins and ours.admins.data.get("requirement") == "CONDITIONAL":
        condition = ours.admins.child(ROLE_CONDITION)
        role = ((_config_of(kc, condition) or {}).get("config") or {}).get("condUserRole") if condition else None
        if role and role != s.admin_role:
            if not allow.loosen:
                raise SetupError(
                    f'Today the second factor is a must for the role "{role}", and the file says "{s.admin_role}". '
                    f'People with the role "{role}" would lose it. If that is what you want, add --allow-loosen.'
                )
            return s, [], True
    return s, [], False


def _want_lines(kc: KeycloakAdmin, wants: list[_Want], loosens: bool = False) -> list[tuple[str, str]]:
    state = LOOSENS if loosens else CHANGE
    lines = []
    for want in wants:
        old = want.node.data.get("requirement", "")
        what = f'sign-in flow, "{want.node.name}"'
        if old != want.requirement:
            lines.append((state, f"{what}: {old.lower()} -> {want.requirement.lower()}"))
        if want.config:
            current = (_config_of(kc, want.node) or {}).get("config") or {}
            for key, value in want.config.items():
                if current.get(key) != value:
                    lines.append((state, f"{what}, {key}: {current.get(key) or 'not set'} -> {value}"))
    return lines


def _apply_wants(kc: KeycloakAdmin, flow: str, wants: list[_Want]) -> None:
    for want in wants:
        if want.config:
            current = _config_of(kc, want.node)
            old = (current or {}).get("config") or {}
            if current is None:
                body = {"alias": want.config_name, "config": want.config}
                kc.write("POST", f"authentication/executions/{want.node.data['id']}/config", body)
            elif any(old.get(key) != value for key, value in want.config.items()):
                body = current | {"config": old | want.config}
                kc.write("PUT", f"authentication/config/{_quote(current['id'])}", body)
        if want.node.data.get("requirement") != want.requirement:
            # Only the requirement changes; the step goes back otherwise as it came.
            body = want.node.data | {"requirement": want.requirement}
            kc.write("PUT", f"authentication/flows/{_quote(flow)}/executions", body)


def _flow_step(kc: KeycloakAdmin, s: Settings, aliases: list[str], loosens: bool) -> Step:
    if FLOW not in aliases:
        lines = [(LOOSENS if loosens else CREATE, f"{_flow_text(s)} (a copy of the built-in one)")]
        if aliases:
            # Seen before the copy is made: somebody signs in with Kerberos today, and that ends.
            nodes = _flow_parts(_executions(kc, BUILTIN_FLOW), BUILTIN_FLOW).nodes
            kerberos = [_Want(node, "DISABLED") for node in nodes if node.provider == "auth-spnego"]
            lines += _want_lines(kc, kerberos)
        return Step(lines, lambda kc: _write_flow(kc, s, copy=True))
    parts = _flow_parts(_executions(kc))
    lines = _want_lines(kc, _flow_wants(s, parts), loosens)
    if _flow_missing(s, parts):
        lines.insert(0, (CREATE, f'part of the sign-in flow "{FLOW}" for the role "{s.admin_role}"'))
    return Step(lines or [(SAME, _flow_text(s))], lambda kc: _write_flow(kc, s, copy=False))


def _write_flow(kc: KeycloakAdmin, s: Settings, *, copy: bool) -> None:
    if copy:
        kc.write("POST", "authentication/flows/browser/copy", {"newName": FLOW})
    parts = _flow_parts(_executions(kc))
    missing = _flow_missing(s, parts)
    if missing:
        part_path = f"authentication/flows/{_quote(ADMIN_FLOW)}/executions/execution"
        if "part" in missing:
            body = {"alias": ADMIN_FLOW, "type": "basic-flow", "description": "Second factor for administrators"}
            kc.write("POST", f"authentication/flows/{_quote(parts.forms.name)}/executions/flow", body)
        for provider in (ROLE_CONDITION, OTP_FORM):
            if provider in missing:
                kc.write("POST", part_path, {"provider": provider})
        if "second" in missing:
            path = f"authentication/flows/{_quote(parts.second.name)}/executions/execution"
            kc.write("POST", path, {"provider": ROLE_CONDITION})
        parts = _flow_parts(_executions(kc))
    _apply_wants(kc, FLOW, _flow_wants(s, parts))


def _setup_action_step(kc: KeycloakAdmin, s: Settings, exists: bool, allow: Allow) -> Step:
    """Setting up the phone must be possible for all, and it waits for every new account when all need it."""
    path = f"authentication/required-actions/{SETUP_ACTION}"
    wanted = {"enabled": True, "defaultAction": s.mfa == "everyone"}
    labels = {"enabled": "set-up of the phone at sign-in", "defaultAction": "set-up of the phone for new accounts"}
    if not exists:
        lines = [(CREATE, f"{labels[key]}: {_onoff(value)}") for key, value in wanted.items()]
        return Step(lines, lambda kc: _merge(kc, path, wanted))
    current = next((a for a in kc.get("authentication/required-actions") if a["alias"] == SETUP_ACTION), None)
    if current is None:
        raise SetupError(
            f'The required action "{SETUP_ACTION}" is not registered in this realm. '
            "Register it in the admin console (Authentication, Required actions) and run this again."
        )
    lines, changes = [], {}
    for key, value in wanted.items():
        old = bool(current.get(key))
        if old == value:
            continue
        if old and not allow.loosen:
            lines.append((STRICTER, f"{labels[key]}: on (the file says off)"))
            continue
        lines.append((LOOSENS if old else CHANGE, f"{labels[key]}: {_onoff(old)} -> {_onoff(value)}"))
        changes[key] = value
    return Step(lines or [(SAME, "set-up of the phone at sign-in")], lambda kc: _merge(kc, path, changes))


def _bind_step(realm: dict | None, allow: Allow) -> Step:
    old = (realm or {}).get("browserFlow") or BUILTIN_FLOW
    if old == FLOW:
        return Step([(SAME, f"sign-in flow in use: {FLOW}")])
    if old != BUILTIN_FLOW and not allow.replace_flow:
        raise SetupError(
            f'This realm signs people in with a flow of its own, "{old}". This tool would put "{FLOW}" in its place, '
            "and whatever is special in the old one would no longer happen. Look at it in the admin console "
            "(Authentication). To replace it, add --replace-flow; the old flow stays there, not in use."
        )
    return Step(
        [_change("sign-in flow in use", old, FLOW)],
        lambda kc: _write_realm(kc, lambda rep: rep.update(browserFlow=FLOW)),
    )


# The forgotten password.


def _reset_wants(executions: list[dict]) -> list[_Want] | None:
    """After the new password the person signs in as usual. None when the flow has no step that sends a mail."""
    nodes = _tree(executions)
    mail = next((node for node in nodes if node.provider == RESET_MAIL), None)
    if mail is None:
        return None
    wants = [_Want(mail, mail.data.get("requirement"), {"force-login": "true"}, f"{RESET_FLOW}-sign-in-again")]
    # Whoever can read the mail must not be able to connect a phone of their own.
    phones = [node.parent or node for node in nodes if node.provider == RESET_OTP]
    return wants + [_Want(node, "DISABLED") for node in phones]


def _reset_step(kc: KeycloakAdmin, realm: dict | None, aliases: list[str]) -> Step:
    text = f'forgotten password, flow "{RESET_FLOW}": sign in again afterwards, with the second factor'
    used = (realm or {}).get("resetCredentialsFlow") or BUILTIN_RESET_FLOW
    if used not in (BUILTIN_RESET_FLOW, RESET_FLOW):
        return Step([(ALONE, f'forgotten password: the realm has a flow of its own, "{used}"')])
    source = RESET_FLOW if RESET_FLOW in aliases else BUILTIN_RESET_FLOW
    lines = []
    if realm is None or source == BUILTIN_RESET_FLOW:
        if realm is not None and _reset_wants(_executions(kc, source)) is None:
            return Step([(ALONE, "forgotten password: the built-in flow was changed and sends no mail")])
        lines.append((CREATE, f"{text} (a copy of the built-in one)"))
    else:
        wants = _reset_wants(_executions(kc, source))
        if wants is None:
            return Step([(ALONE, f'forgotten password: the flow "{RESET_FLOW}" was changed and sends no mail')])
        lines += _want_lines(kc, wants)
    if used != RESET_FLOW:
        lines.append(_change("flow in use for a forgotten password", used, RESET_FLOW))

    def run(kc: KeycloakAdmin) -> None:
        if source == BUILTIN_RESET_FLOW:
            kc.write("POST", f"authentication/flows/{_quote(BUILTIN_RESET_FLOW)}/copy", {"newName": RESET_FLOW})
        _apply_wants(kc, RESET_FLOW, _reset_wants(_executions(kc, RESET_FLOW)) or [])
        if used != RESET_FLOW:
            _write_realm(kc, lambda rep: rep.update(resetCredentialsFlow=RESET_FLOW))

    return Step(lines or [(SAME, text)], run)


# Applications.

ROLES_MAPPER = {
    "name": "idpack-roles",
    "protocol": "openid-connect",
    "protocolMapper": "oidc-usermodel-realm-role-mapper",
    "config": {
        "claim.name": "roles",
        "jsonType.label": "String",
        "multivalued": "true",
        "id.token.claim": "true",
        "access.token.claim": "true",
        "userinfo.token.claim": "true",
    },
}
MFA_MAPPER = {
    "name": "idpack-second-factor",
    "protocol": "openid-connect",
    "protocolMapper": "oidc-amr-mapper",
    "config": {"id.token.claim": "true", "access.token.claim": "true"},
}


def _app_mappers(app: App) -> list[dict]:
    return [ROLES_MAPPER] * app.send_roles + [MFA_MAPPER] * app.send_mfa


def _app_wanted(app: App) -> tuple[dict, dict]:
    """(fields, attributes) of the application. Sign-in happens only on Keycloak's own page."""
    fields = {
        "name": app.name,
        "publicClient": app.public,
        "bearerOnly": False,
        "standardFlowEnabled": True,
        "implicitFlowEnabled": False,
        "directAccessGrantsEnabled": False,
        "serviceAccountsEnabled": False,
        "redirectUris": sorted(app.redirect_uris),
        "webOrigins": ["+"] if app.public else [],
    }
    if app.home_url:
        fields["baseUrl"] = app.home_url
    attributes = {
        "post.logout.redirect.uris": "##".join(app.sign_out_uris),
        "oauth2.device.authorization.grant.enabled": "false",
        "oidc.ciba.grant.enabled": "false",
    }
    if app.pkce:
        attributes["pkce.code.challenge.method"] = "S256"
    return fields, attributes


APP_LABELS = {
    "name": "name",
    "publicClient": "public",
    "bearerOnly": "bearer only",
    "standardFlowEnabled": "sign-in on Keycloak's page",
    "implicitFlowEnabled": "implicit flow",
    "directAccessGrantsEnabled": "password given to the application",
    "serviceAccountsEnabled": "service account",
    "redirectUris": "addresses after sign-in",
    "baseUrl": "home page",
    "post.logout.redirect.uris": "addresses after sign-out",
    "oauth2.device.authorization.grant.enabled": "device flow",
    "oidc.ciba.grant.enabled": "sign-in started by the application",
    "pkce.code.challenge.method": "PKCE",
}


def _app_value(value) -> str:
    if isinstance(value, bool):
        return _onoff(value)
    if isinstance(value, list):
        return _listed([_without_login(uri) for uri in value])
    return {"true": "on", "false": "off"}.get(value, str(value or "none").replace("##", ", "))


# An existing application with one of these is stricter than any that this tool makes.
STRICTER_APP = {"publicClient": False, "bearerOnly": True, "standardFlowEnabled": False}


def _app_changes(app: App, old: dict, allow: Allow) -> tuple[list[tuple[str, str]], dict]:
    """Lines for the plan, and the application as it has to be sent back.

    What an application would lose (addresses, a flow of its own, its secret) needs --allow-loosen.
    """
    fields, attributes = _app_wanted(app)
    del fields["webOrigins"]  # what an existing application needs there, its owner knows
    what = f'application "{app.id}"'
    lines, new = [], dict(old)

    def line(state: str, key: str, before, after) -> None:
        lines.append((state, f"{what}, {APP_LABELS[key]}: {_app_value(before)} -> {_app_value(after)}"))

    def addresses(key: str, has: list[str], wanted: list[str]) -> list[str]:
        extra = [uri for uri in has if uri not in wanted]
        if extra and not allow.loosen:
            lines.append((ALONE, f"{what}, {APP_LABELS[key]}, not in the file: {_app_value(extra)}"))
            wanted = sorted({*has, *wanted})
        if set(has) != set(wanted):
            line(LOOSENS if extra and allow.loosen else CHANGE, key, sorted(has), wanted)
        return wanted

    new["redirectUris"] = addresses("redirectUris", old.get("redirectUris") or [], fields.pop("redirectUris"))
    for key, value in fields.items():
        current = bool(old.get(key)) if isinstance(value, bool) else old.get(key)
        if current == value:
            continue
        if STRICTER_APP.get(key) is current:
            if not allow.loosen:
                text = f"{what}, {APP_LABELS[key]}: {_app_value(current)} (the file says {_app_value(value)})"
                lines.append((STRICTER, text))
                continue
            line(LOOSENS, key, current, value)
        else:
            line(CHANGE, key, current, value)
        new[key] = value

    new["attributes"] = dict(old.get("attributes") or {})
    key = "post.logout.redirect.uris"
    has = [uri for uri in (new["attributes"].get(key) or "").split("##") if uri]
    after = addresses(key, has, [uri for uri in attributes.pop(key).split("##") if uri])
    if set(after) != set(has):
        new["attributes"][key] = "##".join(after)
    for key, value in attributes.items():
        current = new["attributes"].get(key) or ("false" if value == "false" else "")
        if current != value:
            line(CHANGE, key, current, value)
            new["attributes"][key] = value

    own_flows = {key: flow for key, flow in (old.get("authenticationFlowBindingOverrides") or {}).items() if flow}
    if own_flows and allow.loosen:
        lines.append((LOOSENS, f"{what}, sign-in flow of its own: {_listed(sorted(own_flows))} -> none"))
        new["authenticationFlowBindingOverrides"] = dict.fromkeys(own_flows, "")
    elif own_flows:
        lines.append((ALONE, f"{what}, sign-in flow of its own: {_listed(sorted(own_flows))}"))
    return lines, new


def _mapper_changes(app: App, old: dict) -> tuple[list[tuple[str, str]], list[dict]]:
    current = {mapper["name"]: mapper for mapper in old.get("protocolMappers") or []}
    lines, bodies = [], []
    for mapper in _app_mappers(app):
        claim = "roles" if mapper is ROLES_MAPPER else "second factor used"
        found = current.get(mapper["name"])
        if found is None:
            lines.append((CREATE, f'application "{app.id}" is told: {claim}'))
            bodies.append(mapper)
        elif found.get("protocolMapper") != mapper["protocolMapper"] or not (
            mapper["config"].items() <= (found.get("config") or {}).items()
        ):
            lines.append((CHANGE, f'application "{app.id}" is told: {claim}: other settings -> as in this tool'))
            bodies.append(found | mapper | {"config": (found.get("config") or {}) | mapper["config"]})
    return lines, bodies


def _find_client(kc: KeycloakAdmin, client_id: str) -> dict | None:
    return next((item for item in kc.get("clients", clientId=client_id) if item["clientId"] == client_id), None)


def _app_steps(s: Settings, clients: dict[str, dict], allow: Allow) -> list[Step]:
    steps = []
    for app in s.apps:
        old = clients.get(app.id)
        kind = "public, with PKCE" if app.public else "confidential" + (", with PKCE" if app.pkce else "")
        if old is None:
            steps.append(
                Step(
                    [
                        (CREATE, f'application "{app.id}" ({kind}), after sign-in: {_listed(app.redirect_uris)}'),
                        *_mapper_changes(app, {})[0],
                    ],
                    lambda kc, app=app: _create_app(kc, app),
                )
            )
            continue
        if old.get("protocol", "openid-connect") != "openid-connect":
            raise SetupError(
                f'The application "{app.id}" is on the server with another protocol ({old["protocol"]}).'
            )
        lines = _app_changes(app, old, allow)[0] + _mapper_changes(app, old)[0]
        if not any(state in PENDING for state, _ in lines):
            lines.insert(0, (SAME, f'application "{app.id}"'))
        steps.append(Step(lines, lambda kc, app=app: _update_app(kc, app, allow)))
    known = {app.id for app in s.apps} | BUILTIN_CLIENTS
    return steps + [Step([(ALONE, f'application "{name}"')]) for name in sorted(set(clients) - known)]


def _create_app(kc: KeycloakAdmin, app: App) -> None:
    fields, attributes = _app_wanted(app)
    body = {"clientId": app.id, "protocol": "openid-connect", "enabled": True, **fields, "attributes": attributes}
    body["protocolMappers"] = _app_mappers(app)
    kc.write("POST", "clients", body)


def _update_app(kc: KeycloakAdmin, app: App, allow: Allow) -> None:
    old = kc.get(f"clients/{_find_client(kc, app.id)['id']}")
    lines, new = _app_changes(app, old, allow)
    path = f"clients/{old['id']}"
    if any(state in PENDING for state, _ in lines):
        kc.write("PUT", path, new)
    for mapper in _mapper_changes(app, old)[1]:
        if "id" in mapper:
            kc.write("PUT", f"{path}/protocol-mappers/models/{mapper['id']}", mapper)
        else:
            kc.write("POST", f"{path}/protocol-mappers/models", mapper)


def _admin_cli_step(clients: dict[str, dict], exists: bool) -> Step | None:
    """Keycloak gives every realm the client admin-cli, which takes a password without the sign-in page."""
    what = 'application "admin-cli" of this realm, password without the sign-in page'
    if exists and "admin-cli" not in clients:
        return None
    if exists and not clients["admin-cli"].get("directAccessGrantsEnabled"):
        return Step([(SAME, f"{what}: off")])

    def run(kc: KeycloakAdmin) -> None:
        if found := _find_client(kc, "admin-cli"):
            _merge(kc, f"clients/{found['id']}", {"directAccessGrantsEnabled": False})

    return Step([_change(what, "on", "off")], run)


def _notes(s: Settings, steps: list[Step], cli: Step | None, clients: dict[str, dict]) -> list[str]:
    """What a person has to know before the confirmation."""
    notes = []
    if cli and cli.pending:
        notes.append(
            f'"admin-cli" of the realm {s.realm} takes a password without a second factor, so that is switched off. '
            "Scripts that sign in with a user of this realm stop working, also: "
            f"python -m idpack report --auth-realm {s.realm} --username NAME. "
            "Administrators of the master realm are not affected."
        )
    if any(state == LOOSENS for step in steps for state, _ in step.lines):
        notes.append("the lines with LOOSENS make this realm less strict than it is today")
    for app in s.apps:
        for uri in (clients.get(app.id) or {}).get("redirectUris") or []:
            if uri not in app.redirect_uris and (why := uri_problem(uri)):
                notes.append(
                    f'application "{app.id}" sends people to an unsafe address, {_without_login(uri)}: {why}'
                )
    return notes


def _uncovered(kc: KeycloakAdmin, s: Settings, realm: dict | None, clients: dict[str, dict]) -> list[str]:
    """Every way in, on this server, that does not pass our sign-in flow."""
    found = []
    ours = {app.id for app in s.apps}
    for name, client in sorted(clients.items()):
        if client.get("directAccessGrantsEnabled") and name not in ours | {"admin-cli"}:
            found.append(
                f'application "{name}" takes passwords itself: whoever has no phone connected gets in there '
                "with the password alone, without any second factor"
            )
        if any((client.get("authenticationFlowBindingOverrides") or {}).values()):
            found.append(f'application "{name}" has a sign-in flow of its own; check what it asks for')
        if client.get("serviceAccountsEnabled") and name not in ours:
            found.append(f'application "{name}" signs in as itself with its own secret (service account)')
    if realm:
        for provider in kc.get("identity-provider/instances") or []:
            if provider.get("enabled", True):
                found.append(f'people who come in through "{provider.get("alias")}": only that side can ask them')
        reset = realm.get("resetCredentialsFlow") or BUILTIN_RESET_FLOW
        if realm.get("resetPasswordAllowed") and reset not in (BUILTIN_RESET_FLOW, RESET_FLOW):
            found.append(
                f'the forgotten password goes through a flow of this realm, "{reset}"; check what it asks for'
            )
    if s.mfa == "admins":
        found.append(f'people without the role "{s.admin_role}" who have no phone connected: password only')
        found.append(f'people who can administer this realm but don\'t have the role "{s.admin_role}"')
    found.append("administrators in the master realm, which this tool never changes")
    return found


def _open_sessions(kc: KeycloakAdmin, realm: dict) -> list[str]:
    """A new flow asks at the next sign-in. Who is already in, stays in."""
    found = []
    open_now = kc.get("client-session-stats") or []
    if any(int(item.get("active") or 0) for item in open_now):
        longest = _seconds(_number(realm.get("ssoSessionMaxLifespan")))
        found.append(f"people who are signed in right now, until their session ends (at the latest after {longest})")
    if any(int(item.get("offline") or 0) for item in open_now):
        found.append("applications that hold a long-lived (offline) session from before")
    return found


def make_plan(kc: KeycloakAdmin, s: Settings, allow: Allow = Allow()) -> Plan:
    """Read the server and compare it with the settings. This sends no change."""
    if kc.realm.lower() == "master" or s.realm.lower() == "master" or kc.realm != s.realm:
        raise SetupError("This tool changes only the realm named in the settings file, and never the master realm.")
    try:
        realm = kc.get()
    except http.HttpError as error:
        if error.status != 404:
            raise
        realm = None
    if realm is not None and "registrationAllowed" not in realm:
        raise SetupError("This administrator may not read the settings of the realm. Use one with more rights.")
    exists = realm is not None
    clients = {client["clientId"]: client for client in kc.get_all("clients")} if exists else {}
    flows = kc.get("authentication/flows") if exists else []
    aliases = [flow["alias"] for flow in flows]
    bind = _bind_step(realm, allow)
    mode, mode_lines, loosens = _mode(kc, s, realm, aliases, allow)
    flow = _flow_step(kc, mode, aliases, loosens)
    cli = _admin_cli_step(clients, exists)
    steps = [
        _realm_step(kc, s, realm, allow),
        _texts_step(kc, s, exists),
        *_role_steps(kc, s, exists),
        Step(mode_lines) if mode_lines else None,
        flow,
        _setup_action_step(kc, mode, exists, allow),
        bind,
        _reset_step(kc, realm, aliases),
        cli,
        *_group_steps(kc, s, exists),
        *_app_steps(s, clients, allow),
    ]
    for item in flows:
        if item.get("topLevel") and not item.get("builtIn") and item["alias"] not in (FLOW, RESET_FLOW):
            steps.append(Step([(ALONE, f'flow "{item["alias"]}"')]))
    steps = [step for step in steps if step]
    return Plan(
        steps,
        _notes(s, steps, cli, clients),
        _uncovered(kc, mode, realm, clients),
        _open_sessions(kc, realm) if realm and (flow.pending or bind.pending) else [],
    )


def carry_out(
    kc: KeycloakAdmin, s: Settings, plan: Plan, out: Callable[[str], None] = print, allow: Allow = Allow()
) -> bool:
    """Apply the plan, then read everything back. True when nothing is left to change."""
    done: list[str] = []
    for step in plan.pending:
        try:
            step.run(kc)
        except (Exception, KeyboardInterrupt):
            out(f"Stopped at: {step.title}")
            out("Done before that:" if done else "Nothing was done before that.")
            for title in done:
                out(f"  {title}")
            out("Run the same command again: it reads the server and continues with what is left.")
            raise
        done.append(step.title)
    left = make_plan(kc, s, allow)
    plan.uncovered = left.uncovered
    if not left.pending:
        stricter = any(state == STRICTER for step in left.steps for state, _ in step.lines)
        more = ", and it is stricter where the plan says so" if stricter else ""
        out(f"Checked: the server now matches the settings file{more}.")
        return True
    out("The server still differs from the settings file:")
    for step in left.pending:
        for state, text in step.lines:
            if state in PENDING:
                out(f"  {state:<15} {text}")
    return False


# --- The command -------------------------------------------------------------------------------------------------


def explain(error: http.HttpError, username: str) -> str:
    text = str(error)
    if "/openid-connect/token" in text and error.status in (400, 401):
        return (
            f"Keycloak refused the sign-in of {username}. Either the password is wrong, or this administrator has "
            "a second factor, which a script can't give. Use a temporary administrator for the setup."
        )
    if error.status == 403:
        return f"{username} may not do this on the server: {text}"
    return text


def unexpected(url: str, error: Exception) -> str:
    """An answer that is JSON but not what Keycloak sends, for example from another program at that address."""
    what = f"no {error}" if isinstance(error, KeyError) else type(error).__name__
    return f"The server at {url} gave an answer that Keycloak would not give ({what}). Is the address right?"


def _confirmed(realm: str) -> bool:
    if not sys.stdin or not sys.stdin.isatty():
        print("Nothing was changed. Without a terminal, add --yes to confirm.", file=sys.stderr)
        return False
    if input(f"Type the realm name ({realm}) to apply this plan: ").strip() == realm:
        return True
    print("The name does not match. Nothing was changed.", file=sys.stderr)
    return False


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="idpack keycloak",
        description="Set up a Keycloak realm from a settings file. Without --apply it only shows the plan.",
        epilog=f"The administrator's password comes from {PASSWORD_ENV} or a prompt. Self-registration is off.",
    )
    parser.add_argument("--settings", required=True, metavar="FILE", help="JSON file, see examples/klinika-demo.json")
    parser.add_argument("--url", required=True, help="address of Keycloak, for example https://sso.example.com")
    parser.add_argument("--username", required=True, metavar="NAME", help="administrator in the master realm")
    parser.add_argument("--apply", action="store_true", help="make the changes, after a confirmation")
    parser.add_argument("--yes", action="store_true", help="with --apply: don't ask for the confirmation")
    parser.add_argument(
        "--allow-loosen", action="store_true", help="let the file win also where the server is stricter today"
    )
    parser.add_argument(
        "--replace-flow", action="store_true", help="take the place of a sign-in flow that the realm made itself"
    )
    options = parser.parse_args(argv)

    try:
        settings = read_settings(load_json(options.settings))
        http.check_url(options.url)
    except SettingsError as error:
        print("The settings file needs a correction:", file=sys.stderr)
        for problem in error.problems:
            print(f"  {problem}", file=sys.stderr)
        return 2
    except ValueError as error:
        print(error, file=sys.stderr)
        return 2

    try:
        password = secret.ask(PASSWORD_ENV, f"Password of {options.username}")
        login = {"username": options.username, "password": password}
        allow = Allow(loosen=options.allow_loosen, replace_flow=options.replace_flow)
        plan = make_plan(KeycloakAdmin(options.url, settings.realm, **login), settings, allow)
        print(f'Plan for the realm "{settings.realm}" on {options.url}')
        plan.show(print)
        if not plan.pending:
            print("Nothing to change.")
            return 0
        if not options.apply:
            print("Nothing was changed. Add --apply to make these changes.")
            return 0
        if not options.yes and not _confirmed(settings.realm):
            return 1
        kc = KeycloakAdmin(options.url, settings.realm, **login, allow_writes=True)
        if not carry_out(kc, settings, plan, allow=allow):
            return 1
        plan.show_uncovered(print)
        for app in settings.apps:
            if not app.public:
                print(f'The secret of "{app.id}" is in the admin console: Clients, {app.id}, Credentials.')
        return 0
    except http.HttpError as error:
        print(explain(error, options.username), file=sys.stderr)
        return 1
    except (SetupError, secret.MissingSecret) as error:
        print(error, file=sys.stderr)
        return 1
    except (KeyError, TypeError, AttributeError, ValueError) as error:
        print(unexpected(options.url, error), file=sys.stderr)
        return 1
    except OSError as error:
        print(f"The connection to {options.url} broke: {type(error).__name__}. Run this again.", file=sys.stderr)
        return 1
