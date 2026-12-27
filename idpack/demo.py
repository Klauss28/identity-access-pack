"""Single sign-on with a second factor, live on this computer, with a made-up clinic.

Starts a Keycloak container of its own, sets it up with examples/klinika-demo.json, and runs two small
applications next to it. Everything listens on 127.0.0.1 only and is gone after Ctrl+C.
"""

import argparse
import base64
import binascii
import collections
import hmac
import html.parser
import http.cookiejar
import json
import os
import secrets
import shutil
import socket
import subprocess  # noqa: S404 - runs docker, always with a list of arguments and never through a shell
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from . import demo_apps, keycloak, secret
from .http import LOCAL_HOSTS, HttpError, request
from .kc import KeycloakAdmin

IMAGE = "quay.io/keycloak/keycloak:26.8.4"
IMAGE_SIZE = "265 MB"
CONTAINER = "idpack-demo"
LABEL = "idpack.demo"
SETTINGS = Path(__file__).resolve().parent.parent / "examples" / "klinika-demo.json"

ADMIN = "admin"
ADMIN_ENV = "IDPACK_DEMO_ADMIN_PASSWORD"
USER_ENV = "IDPACK_DEMO_USER_PASSWORD"
BOOTSTRAP_NAME = "KC_BOOTSTRAP_ADMIN_USERNAME"
BOOTSTRAP_PASSWORD = "KC_BOOTSTRAP_ADMIN_PASSWORD"  # noqa: S105 - the name of a variable, not a password

PORT, PORT_FILES, PORT_BILLING = 8180, 8181, 8182


@dataclass(frozen=True)
class DemoUser:
    username: str
    first_name: str
    group: str


USERS = (
    DemoUser("mjeku.demo", "Mjeku", "Mjekët"),
    DemoUser("recepsioni.demo", "Recepsioni", "Recepsioni"),
    DemoUser("admin.demo", "Administratori", "Administratorët"),
)


class DemoError(RuntimeError):
    """Something a person can fix. The message says what."""


# --- Docker ------------------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Result:
    code: int
    out: str
    err: str = ""


def _decode(data: bytes) -> str:
    # wsl.exe answers in UTF-16 when it speaks for itself.
    return data.decode("utf-16-le" if b"\x00" in data else "utf-8", "replace").replace("\ufeff", "")


class Runner:
    """The only place that starts programs. Tests put their own in its place."""

    def which(self, name: str) -> bool:
        return shutil.which(name) is not None

    def run(self, args: list[str], timeout: float = 60) -> Result:
        try:
            done = subprocess.run(
                args, stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout, env=self._env(), check=False
            )
        except (OSError, subprocess.TimeoutExpired) as error:
            return Result(1, "", type(error).__name__)
        return Result(done.returncode, _decode(done.stdout), _decode(done.stderr))

    def show(self, args: list[str]) -> int:
        """Run with the output on the screen, for the download."""
        return subprocess.run(args, stdin=subprocess.DEVNULL, env=self._env(), check=False).returncode

    def start(self, args: list[str], env: dict[str, str]):
        # In a group of its own, so that Ctrl+C reaches only this program, which then stops the container in order.
        own_group = (
            {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP} if os.name == "nt" else {"start_new_session": True}
        )
        return subprocess.Popen(
            args,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            env=self._env() | env,
            **own_group,
        )

    @staticmethod
    def _env() -> dict[str, str]:
        # The demo's passwords go to the container only, under Keycloak's own names.
        hidden = {ADMIN_ENV, USER_ENV, BOOTSTRAP_PASSWORD}
        return {key: value for key, value in os.environ.items() if key not in hidden} | {"WSL_UTF8": "1"}


@dataclass(frozen=True)
class Docker:
    prefix: tuple[str, ...]
    runner: Runner

    @property
    def through_wsl(self) -> bool:
        return self.prefix[0] == "wsl.exe"

    def __call__(self, *args: str, timeout: float = 60) -> Result:
        return self.runner.run([*self.prefix, *args], timeout)

    def command(self, *args: str) -> str:
        """The command as a person would type it."""
        return " ".join([*(part for part in self.prefix if part != "--exec"), *args])

    def works(self, tries: int = 1, pause: float = 3) -> bool:
        for left in reversed(range(tries)):
            answer = self("version", "--format", "{{.Server.Version}}")
            if answer.code == 0:
                return True
            # A Linux distribution that has just been woken up may still be starting docker.
            if left and "daemon" in (answer.out + answer.err).lower():
                time.sleep(pause)
            else:
                return False
        return False

    def start_env(self, values: dict[str, str]) -> dict[str, str]:
        """Pass values through the environment. WSL hands over only the names listed in WSLENV."""
        if not self.through_wsl:
            return values
        listed = [part for part in os.environ.get("WSLENV", "").split(":") if part]
        return values | {"WSLENV": ":".join([*listed, *(f"{name}/u" for name in values)])}


def find_docker(runner: Runner, wsl: str | None = None) -> Docker:
    if wsl is None and runner.which("docker"):
        direct = Docker(("docker",), runner)
        if direct.works():
            return direct
    if not runner.which("wsl.exe"):
        raise DemoError("Docker was not found, or it is not running. Start it and try again.")
    listing = runner.run(["wsl.exe", "--list", "--quiet"])
    names = [line.strip() for line in listing.out.splitlines() if line.strip()] if listing.code == 0 else []
    if wsl is not None:
        if wsl not in names:
            raise DemoError(f'There is no WSL distribution "{wsl}". Found: {", ".join(names) or "none"}.')
        names = [wsl]
    for name in names:
        docker = Docker(("wsl.exe", "-d", name, "--exec", "docker"), runner)
        if docker.works(tries=5):
            return docker
    where = f'in the WSL distribution "{wsl}"' if wsl else "here or in a WSL distribution"
    raise DemoError(f"Docker does not answer {where}. Start it and try again.")


def ensure_image(docker: Docker, download: bool) -> None:
    if docker("image", "inspect", "--format", "{{.Id}}", IMAGE).code == 0:
        return
    if not download:
        raise DemoError(
            f"The Keycloak image is not on this computer yet ({IMAGE_SIZE}). Nothing was downloaded.\n"
            f"Get it with:  {docker.command('pull', IMAGE)}\n"
            "or run the demo with --download."
        )
    print(f"Downloading {IMAGE} ({IMAGE_SIZE}) ...")
    if docker.runner.show([*docker.prefix, "pull", IMAGE]) != 0:
        raise DemoError("The download did not work. See the message above.")


@dataclass(frozen=True)
class Found:
    """The container that has the demo's name now."""

    number: str
    run: str | None  # which run of the demo started it; None: it is not the demo's
    running: bool


def find_container(docker: Docker) -> Found | None:
    wanted = "{{.Id}} {{.State.Running}} {{json .Config.Labels}}"
    answer = docker("container", "inspect", "--format", wanted, CONTAINER)
    if answer.code != 0:
        if "no such" in (answer.out + answer.err).lower():
            return None
        raise DemoError(f"Docker could not be asked about the container {CONTAINER}: {answer.err.strip()}")
    try:
        number, running, labels = answer.out.strip().split(" ", 2)
        run = (json.loads(labels) or {}).get(LABEL)
    except (ValueError, TypeError, AttributeError):
        raise DemoError(
            f"Docker's answer about the container {CONTAINER} can't be read, so it was left alone."
        ) from None
    return Found(number, run, running == "true")


ALREADY_RUNNING = (
    "A demo is already running. Use that one, or stop it with Ctrl+C in its window. "
    "If its window is gone, add --replace: that ends the running one and starts a new one."
)


def remove_own_container(docker: Docker, *, replace: bool = False) -> bool:
    """Remove what an earlier demo left behind, and a running demo only with `replace`.

    A container with the same name but without the demo's label is never touched.
    """
    found = find_container(docker)
    if found is None:
        return False
    if found.run is None:
        raise DemoError(
            f'A container named "{CONTAINER}" is already there and does not belong to this demo. '
            "It was left alone. Rename it, then try again."
        )
    if found.running and not replace:
        raise DemoError(ALREADY_RUNNING)
    _remove(docker, found.number, force=replace)
    return True


def _remove(docker: Docker, number: str, *, force: bool) -> None:
    # By its ID, so that a container that took the name in the meantime is safe. Without --force Docker itself
    # refuses to remove one that runs.
    docker("rm", *(["--force"] if force else []), "--volumes", number)
    for _ in range(20):
        found = find_container(docker)
        if found is None or found.number != number:
            return
        time.sleep(0.5)
    raise DemoError(f"The container {CONTAINER} could not be removed. See: {docker.command('ps', '-a')}")


def run_args(docker: Docker, port: int, run: str) -> list[str]:
    """The command that starts Keycloak. It names the two variables but holds no value of them."""
    return [
        *docker.prefix,
        "run",
        "--rm",
        "--pull",
        "never",
        "--name",
        CONTAINER,
        "--label",
        f"{LABEL}={run}",
        "--publish",
        f"127.0.0.1:{port}:8080",
        "--env",
        BOOTSTRAP_NAME,
        "--env",
        BOOTSTRAP_PASSWORD,
        IMAGE,
        "start-dev",
    ]


class Container:
    """Keycloak as a child of this program. With WSL that also keeps the Linux side awake."""

    def __init__(self, docker: Docker, port: int, admin_password: str):
        self.docker = docker
        self.run = secrets.token_hex(8)
        self.hidden = admin_password
        self.log: collections.deque[str] = collections.deque(maxlen=200)
        env = docker.start_env({BOOTSTRAP_NAME: ADMIN, BOOTSTRAP_PASSWORD: admin_password})
        self.process = docker.runner.start(run_args(docker, port, self.run), env)
        self.reader = threading.Thread(target=self._read, daemon=True)
        self.reader.start()

    def _read(self) -> None:
        for line in self.process.stdout:
            self.log.append(line.decode("utf-8", "replace").rstrip())

    def running(self) -> bool:
        return self.process.poll() is None

    def last_lines(self, count: int = 15) -> str:
        if not self.running():
            self.reader.join(2)
        lines = [line.replace(self.hidden, "***") for line in list(self.log)[-count:]]
        return "\n".join(f"  | {line}" for line in lines) or "  | (no output)"

    def stop(self) -> bool:
        """Remove the container that this run started. True when there was one."""
        try:
            found = find_container(self.docker)
            if found is None or found.run != self.run:
                return False
            _remove(self.docker, found.number, force=True)
            return True
        finally:
            try:
                self.process.wait(15)
            except subprocess.TimeoutExpired:
                self.process.kill()


def wait_ready(container: Container, url: str, timeout: float, pause: float = 1) -> None:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if not container.running():
            raise DemoError(f"Keycloak stopped before it was ready. Its last lines:\n{container.last_lines()}")
        try:
            request("GET", f"{url}/realms/master", timeout=5)
            return
        except (HttpError, OSError, ValueError):
            time.sleep(pause)
    raise DemoError(
        f"Keycloak was not ready after {timeout:.0f} seconds. Try again with a longer --timeout. "
        f"Its last lines:\n{container.last_lines()}"
    )


# --- Set-up ------------------------------------------------------------------------------------------------------


def port_free(port: int) -> bool:
    """Free means that nobody answers there and that this program may listen there."""
    with socket.socket() as probe:
        probe.settimeout(0.5)
        if probe.connect_ex(("127.0.0.1", port)) == 0:
            return False
    with socket.socket() as probe:
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            probe.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        else:
            probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            probe.bind(("127.0.0.1", port))
        except OSError:
            return False
    return True


def check_port(port: int, option: str, what: str, tries: int = 1) -> None:
    for left in reversed(range(tries)):
        if port_free(port):
            return
        if left:
            time.sleep(1)
    raise DemoError(f"Port {port} ({what}) is already in use on this computer. Choose another one with {option}.")


def load_settings(port_files: int, port_billing: int) -> keycloak.Settings:
    """The example clinic, with the addresses moved when other ports were chosen."""
    data = keycloak.load_json(SETTINGS)
    ports = {"kartelat": (PORT_FILES, port_files), "faturimi": (PORT_BILLING, port_billing)}
    for app in data["applications"]:
        usual, chosen = ports[app["id"]]
        old, new = f"http://127.0.0.1:{usual}/", f"http://127.0.0.1:{chosen}/"
        app["home_url"] = app["home_url"].replace(old, new)
        for key in ("redirect_uris", "sign_out_uris"):
            app[key] = [uri.replace(old, new) for uri in app[key]]
    return keycloak.read_settings(data)


def set_up(url: str, settings: keycloak.Settings, admin_password: str) -> KeycloakAdmin:
    kc = KeycloakAdmin(url, settings.realm, username=ADMIN, password=admin_password, allow_writes=True)
    plan = keycloak.make_plan(kc, settings)
    if plan.pending and not keycloak.carry_out(kc, settings, plan, lambda text: print(f"  {text}")):
        raise DemoError("The clinic was not set up completely.")
    return kc


def create_users(kc: KeycloakAdmin, password: str) -> None:
    for user in USERS:
        if any(found["username"] == user.username for found in kc.get("users", username=user.username, exact="true")):
            continue
        body = {
            "username": user.username,
            "firstName": user.first_name,
            "lastName": "Shembull",
            "email": f"{user.username}@example.test",
            "emailVerified": True,
            "enabled": True,
            "groups": [f"/{user.group}"],
            "credentials": [{"type": "password", "value": password, "temporary": False}],
        }
        kc.write("POST", "users", body)


def check_user_password(password: str, settings: keycloak.Settings) -> None:
    if len(password) < settings.password_length:
        raise DemoError(f"The password of the demo users needs at least {settings.password_length} characters.")
    if password.lower() in {user.username for user in USERS}:
        raise DemoError("The password of the demo users must not be a user name.")


# --- One-time codes (RFC 6238) -----------------------------------------------------------------------------------


def one_time_code(key: bytes, counter: int, digits: int = 6, algorithm: str = "sha1") -> str:
    digest = hmac.new(key, counter.to_bytes(8, "big"), algorithm).digest()
    offset = digest[-1] & 0x0F
    number = int.from_bytes(digest[offset : offset + 4], "big") & 0x7FFFFFFF
    return str(number % 10**digits).zfill(digits)


def totp(key: bytes, at: float, digits: int = 6, step: int = 30, algorithm: str = "sha1") -> str:
    return one_time_code(key, int(at) // step, digits, algorithm)


class Phone:
    """Stands in for the authenticator app. It never gives the same code twice, because a code works only once."""

    def __init__(self, key: bytes, now: Callable[[], float] = time.time, sleep: Callable[[float], None] = time.sleep):
        self.key, self.now, self.sleep = key, now, sleep
        self.last = -1

    def code(self) -> str:
        while int(self.now()) // 30 <= self.last:
            self.sleep((self.last + 1) * 30 - self.now() + 0.5)
        self.last = int(self.now()) // 30
        return one_time_code(self.key, self.last)

    def wrong_code(self) -> str:
        """A code that no moment near now would give."""
        near = {one_time_code(self.key, int(self.now()) // 30 + shift) for shift in range(-3, 4)}
        return next(code for code in (str(n).zfill(6) for n in range(123456, 123556)) if code not in near)


# --- A browser for --check ---------------------------------------------------------------------------------------


@dataclass
class Form:
    action: str
    fields: dict[str, str] = field(default_factory=dict)


class Page(html.parser.HTMLParser):
    """What the check needs from a page: forms, links by ID, and texts by ID."""

    VOID = {"input", "br", "img", "link", "meta", "hr"}

    def __init__(self, url: str, status: int, text: str):
        super().__init__()
        self.url, self.status = url, status
        self.forms: list[Form] = []
        self.links: dict[str, str] = {}
        self.texts: dict[str, str] = {}
        self.marks: dict[str, dict[str, str]] = {}
        self._open: list[tuple[str, str]] = []
        self._form: Form | None = None
        self.feed(text)

    def handle_starttag(self, tag, attrs):
        data = {key: value or "" for key, value in attrs}
        name = data.get("id", "")
        if tag == "form":
            self._form = Form(urllib.parse.urljoin(self.url, data.get("action", "")))
            self.forms.append(self._form)
        elif tag == "input" and self._form and data.get("name"):
            if data.get("type") not in ("checkbox", "radio", "submit", "button") or "checked" in data:
                self._form.fields[data["name"]] = data.get("value", "")
        elif tag == "a" and name:
            self.links[name] = urllib.parse.urljoin(self.url, data.get("href", ""))
        if name:
            self.marks[name] = data
            self.texts.setdefault(name, "")
        if tag not in self.VOID:
            self._open.append((tag, name))

    def handle_endtag(self, tag):
        if tag == "form":
            self._form = None
        for index in reversed(range(len(self._open))):
            if self._open[index][0] == tag:
                del self._open[index:]
                break

    def handle_data(self, data):
        for _, name in self._open:
            if name:
                self.texts[name] += data

    def form_with(self, name: str) -> Form | None:
        return next((form for form in self.forms if name in form.fields), None)

    @property
    def kind(self) -> str:
        """Which of the pages this is that the check knows."""
        for name, kind in (("totpSecret", "phone set-up"), ("otp", "code"), ("password", "password")):
            if self.form_with(name):
                return kind
        if "username" in self.marks and "second-factor" in self.marks:
            return "application"
        if "signed_out" in self.marks:
            return "signed out"
        return f"another page (status {self.status})"


class Browser:
    """A fresh browser: its own cookies, follows redirects, talks only to this computer."""

    def __init__(self):
        # Keycloak marks its cookies "Secure" also on 127.0.0.1, and browsers accept that for this address.
        policy = http.cookiejar.DefaultCookiePolicy(secure_protocols=("http", "https"))
        self.opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar(policy)),
            _LocalRedirects,
        )

    def open(self, url: str, form: dict[str, str] | None = None) -> Page:
        data = urllib.parse.urlencode(form).encode() if form is not None else None
        ask = urllib.request.Request(_local(url), data=data, headers={"Accept": "text/html"})
        try:
            with self.opener.open(ask, timeout=30) as answer:
                return Page(answer.url, answer.status, answer.read().decode("utf-8", "replace"))
        except urllib.error.HTTPError as error:
            with error:
                return Page(error.url, error.code, error.read().decode("utf-8", "replace"))
        except (urllib.error.URLError, OSError) as error:
            raise StepFailed(f"no answer from {urllib.parse.urlsplit(url).netloc} ({type(error).__name__})") from None

    def send(self, form: Form, **values: str) -> Page:
        return self.open(form.action, form.fields | values)


def _local(url: str) -> str:
    if urllib.parse.urlsplit(url).hostname not in LOCAL_HOSTS:
        raise StepFailed("a page points outside this computer")
    return url


class _LocalRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return super().redirect_request(req, fp, code, msg, headers, _local(newurl))


# --- The check ---------------------------------------------------------------------------------------------------


class StepFailed(RuntimeError):
    pass


def _expect(page: Page, kind: str) -> Page:
    if page.kind != kind:
        raise StepFailed(f"expected the page: {kind}; got: {page.kind}")
    return page


def _expect_user(page: Page, username: str) -> Page:
    _expect(page, "application")
    if page.texts["username"] != username:
        raise StepFailed("the application shows another user")
    return page


def read_key(browser: Browser, page: Page) -> tuple[Page, bytes]:
    """The key for the authenticator app, as a person who can't scan the picture would read it."""
    if link := page.links.get("mode-manual"):
        page = _expect(browser.open(link), "phone set-up")
    shown = "".join(page.texts.get("kc-totp-secret-key", "").split())
    if shown:
        try:
            return page, base64.b32decode(shown.upper() + "=" * (-len(shown) % 8))
        except binascii.Error:
            raise StepFailed("the key on the page can't be read") from None
    return page, page.form_with("totpSecret").fields["totpSecret"].encode()


class Check:
    """The whole story without a person. Stops at the first step that fails."""

    def __init__(self, files: str, billing: str, password: str, phone: Callable[[bytes], Phone] | None = None):
        self.files, self.billing, self.password = files, billing, password
        self.new_phone = phone or Phone
        self.user = USERS[0].username

    def run(self, out: Callable[[str], None] = print) -> bool:
        steps = [
            ("Kartelat sends a new visitor to the sign-in page", self.first_visit),
            ("The first sign-in asks to connect the phone", self.first_sign_in),
            ("With the phone connected, Kartelat shows who is signed in", self.connect_phone),
            ("Faturimi opens without a password and without a code", self.single_sign_on),
            ("A new browser is asked for the password, then for the code", self.second_browser),
            ("A wrong code is refused", self.wrong_code),
            ("The right code opens Kartelat, which sees the second factor", self.right_code),
            ("Signing out in Kartelat signs out of Faturimi too", self.sign_out),
        ]
        for number, (title, step) in enumerate(steps, 1):
            try:
                step()
            except (StepFailed, KeyError, AttributeError) as error:
                reason = str(error) if isinstance(error, StepFailed) else "the page looks different than expected"
                out(f"  failed  {title}: {reason}")
                if number < len(steps):
                    out(f"  {len(steps) - number} steps were not run")
                return False
            out(f"  ok      {title}")
        return True

    def first_visit(self) -> None:
        self.browser = Browser()
        self.page = _expect(self.browser.open(f"{self.files}/"), "password")

    def _password(self) -> None:
        self.page = self.browser.send(self.page.form_with("password"), username=self.user, password=self.password)

    def first_sign_in(self) -> None:
        self._password()
        _expect(self.page, "phone set-up")

    def connect_phone(self) -> None:
        self.page, key = read_key(self.browser, self.page)
        self.phone = self.new_phone(key)
        self.page = self.browser.send(
            self.page.form_with("totpSecret"), totp=self.phone.code(), userLabel="Demo phone"
        )
        _expect_user(self.page, self.user)

    def single_sign_on(self) -> None:
        _expect_user(self.browser.open(f"{self.billing}/"), self.user)

    def second_browser(self) -> None:
        self.browser = Browser()
        self.page = _expect(self.browser.open(f"{self.files}/"), "password")
        self._password()
        _expect(self.page, "code")

    def wrong_code(self) -> None:
        self.page = self.browser.send(self.page.form_with("otp"), otp=self.phone.wrong_code())
        _expect(self.page, "code")

    def right_code(self) -> None:
        self.page = self.browser.send(self.page.form_with("otp"), otp=self.phone.code())
        _expect_user(self.page, self.user)
        if self.page.marks["second-factor"].get("data-used") != "yes":
            raise StepFailed("the application was not told about the second factor")

    def sign_out(self) -> None:
        _expect_user(self.browser.open(f"{self.billing}/"), self.user)
        _expect(self.browser.open(f"{self.files}/logout", {}), "signed out")
        _expect(self.browser.open(f"{self.billing}/"), "password")
        _expect(self.browser.open(f"{self.files}/"), "password")


# --- The command -------------------------------------------------------------------------------------------------


def script(files: str, billing: str, url: str, settings: keycloak.Settings) -> str:
    realm = settings.realm
    doctor, desk, _ = (user.username for user in USERS)
    return f"""
Ready. The clinic runs on this computer.

  Kartelat  {files}/
  Faturimi  {billing}/
  Keycloak  {url}/admin/   (user {ADMIN}, realm {realm})

What to click and what it shows (users: {", ".join(user.username for user in USERS)}):

  1. Open Kartelat, the patient files. The clinic's sign-in page appears.
     The application never sees the password. Only Keycloak checks it.
  2. Sign in as {doctor}. The page asks to connect a phone. Scan the picture and type the code.
     Nobody gets into these two applications without the second factor.
  3. In Kartelat, click "Open: Billing". Faturimi, the billing application, opens at once.
     One sign-in for both applications, with no second password.
  4. Click "Sign out of everything", then open both applications again. Both ask for the password.
     Signing out ends the session everywhere, not in one application only.
  5. Sign in as {doctor} again. Now it asks for the password and then for the code.
  6. In a private window, sign in as {desk} (this user connects a phone too).
     Faturimi shows the invoices, Kartelat shows no files: each role sees only its own data.
  7. In Keycloak, open the realm {realm} and then Events.
     Every sign-in is kept for {settings.retention_days} days, which is how unused accounts are found.

The Keycloak administrator of this demo signs in with the password alone. That account is outside the clinic's
realm, and on a real server it needs a second factor of its own.
Every start of the demo is new: delete the old "Klinika Demo" entry from the phone first.
Stop with Ctrl+C.
"""


def _password(env_name: str, prompt: str, random_when_missing: bool) -> str:
    if random_when_missing and not os.environ.get(env_name):
        return secrets.token_urlsafe(24)
    return secret.ask(env_name, prompt)


def _wait_for_ctrl_c(container: Container) -> None:
    while container.running():
        time.sleep(0.5)
    raise DemoError(f"Keycloak stopped by itself. Its last lines:\n{container.last_lines()}")


def _run(options: argparse.Namespace, runner: Runner) -> int:
    settings = load_settings(options.port_kartelat, options.port_faturimi)
    docker = find_docker(runner, options.wsl)
    ensure_image(docker, options.download)
    left_over = remove_own_container(docker, replace=options.replace)
    if left_over:
        print("Removed the container of an earlier demo.")
    # A demo that was just replaced needs a moment to give its ports back.
    tries = 10 if left_over else 1
    check_port(options.port_kartelat, "--port-kartelat", "Kartelat", tries)
    check_port(options.port_faturimi, "--port-faturimi", "Faturimi", tries)
    check_port(options.port, "--port", "Keycloak", tries)

    admin_password = _password(ADMIN_ENV, "Choose a password for the Keycloak administrator", options.check)
    user_password = _password(USER_ENV, "Choose a password for the demo users", options.check)
    check_user_password(user_password, settings)

    url = f"http://127.0.0.1:{options.port}"
    print("Starting Keycloak. This takes up to a minute or two ...")
    container = None
    servers = []
    try:
        container = Container(docker, options.port, admin_password)
        wait_ready(container, url, options.timeout)
        print("Setting up the clinic ...")
        create_users(set_up(url, settings, admin_password), user_password)
        provider = demo_apps.Provider(url, settings.realm)
        servers = demo_apps.start(provider, options.port_kartelat, options.port_faturimi)
        files, billing = (server.base for server in servers)
        if options.check:
            print("Checking the sign-in, step by step:")
            passed = Check(files, billing, user_password).run()
            print("All steps passed." if passed else "The check failed.")
            return 0 if passed else 1
        print(script(files, billing, url, settings))
        _wait_for_ctrl_c(container)
        return 0
    except KeyboardInterrupt:
        return 130 if options.check else 0
    finally:
        print("Stopping the demo ...")
        demo_apps.stop(servers)
        if container and container.stop():
            print("The demo's container was removed.")


def _port(text: str) -> int:
    number = int(text)
    if not 1024 <= number <= 65535:
        raise argparse.ArgumentTypeError("must be between 1024 and 65535")
    return number


def main(argv: list[str], runner: Runner | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="idpack demo",
        description="A made-up clinic with single sign-on and a second factor, live on this computer.",
        epilog=f"Passwords come from {ADMIN_ENV} and {USER_ENV}, or from a prompt.",
    )
    parser.add_argument(
        "--check", action="store_true", help="run every step without a person and report ok or failed"
    )
    parser.add_argument("--wsl", metavar="NAME", help="use docker inside this WSL distribution")
    parser.add_argument("--download", action="store_true", help=f"allow the download of Keycloak ({IMAGE_SIZE})")
    parser.add_argument("--replace", action="store_true", help="end a demo that is still running")
    parser.add_argument("--port", type=_port, default=PORT, help=f"Keycloak (usually {PORT})")
    parser.add_argument("--port-kartelat", type=_port, default=PORT_FILES, help=f"Kartelat (usually {PORT_FILES})")
    parser.add_argument(
        "--port-faturimi", type=_port, default=PORT_BILLING, help=f"Faturimi (usually {PORT_BILLING})"
    )
    parser.add_argument("--timeout", type=int, default=240, metavar="SECONDS", help="how long to wait for Keycloak")
    options = parser.parse_args(argv)
    if len({options.port, options.port_kartelat, options.port_faturimi}) != 3:
        parser.error("the three ports must be different")
    try:
        return _run(options, runner or Runner())
    except HttpError as error:
        print(keycloak.explain(error, ADMIN), file=sys.stderr)
    except keycloak.SettingsError as error:
        print("The settings file of the demo needs a correction:\n  " + "\n  ".join(error.problems), file=sys.stderr)
    except (DemoError, demo_apps.SignInError, keycloak.SetupError, secret.MissingSecret) as error:
        print(error, file=sys.stderr)
    except (KeyError, TypeError, AttributeError, ValueError) as error:
        print(keycloak.unexpected(f"127.0.0.1:{options.port}", error), file=sys.stderr)
    except OSError as error:
        print(f"The demo stopped: {type(error).__name__}: {error.strerror or error}", file=sys.stderr)
    return 1
