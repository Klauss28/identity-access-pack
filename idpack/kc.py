"""Keycloak admin API client. Read-only unless it is created with allow_writes=True."""

import time
import urllib.parse

from . import http


class NoToken(http.HttpError):
    """The sign-in was answered, but not by something that gives out tokens."""


class ReadOnly(RuntimeError):
    pass


class KeycloakAdmin:
    """Sign in with an administrator (password) or with a client that has its own service account (secret)."""

    def __init__(
        self,
        base_url: str,
        realm: str,
        *,
        username: str | None = None,
        password: str | None = None,
        client_id: str = "admin-cli",
        client_secret: str | None = None,
        auth_realm: str | None = None,
        allow_writes: bool = False,
    ):
        self.base_url = http.check_url(base_url.rstrip("/"))
        self.realm = realm
        self.auth_realm = auth_realm or ("master" if username else realm)
        self.allow_writes = allow_writes
        self._login = {"client_id": client_id}
        if username:
            self._login |= {"grant_type": "password", "username": username, "password": password or ""}
        else:
            self._login |= {"grant_type": "client_credentials", "client_secret": client_secret or ""}
        self._token = ""
        self._expires = 0.0

    def _bearer(self) -> str:
        if time.monotonic() >= self._expires:
            url = f"{self.base_url}/realms/{_quote(self.auth_realm)}/protocol/openid-connect/token"
            answer, _ = http.request("POST", url, form=self._login)
            if not isinstance(answer, dict) or not answer.get("access_token"):
                raise NoToken(200, "The server answered the sign-in, but sent no access token. Check --url.")
            self._token = answer["access_token"]
            self._expires = time.monotonic() + max(5, answer.get("expires_in", 60) - 15)
        return self._token

    def _url(self, path: str, query: dict | None) -> str:
        """Paths are below the realm. A path that starts with '/' is below /admin."""
        root = f"{self.base_url}/admin"
        url = root + path if path.startswith("/") else f"{root}/realms/{_quote(self.realm)}/{path}".rstrip("/")
        return url + ("?" + urllib.parse.urlencode(query) if query else "")

    def get(self, path: str = "", **query):
        return http.request("GET", self._url(path, query), token=self._bearer())[0]

    def get_all(self, path: str, page: int = 100, **query):
        """Yield every item of a paged list."""
        first = 0
        while True:
            items = self.get(path, first=first, max=page, **query)
            yield from items
            if len(items) < page:
                return
            first += page

    def write(self, method: str, path: str, body=None):
        """Change something. Returns (JSON answer or None, headers); a new object's address is in Location."""
        if not self.allow_writes:
            raise ReadOnly(f"Read-only: {method} {path} was not sent.")
        return http.request(method, self._url(path, None), token=self._bearer(), body=body)


def _quote(text: str) -> str:
    return urllib.parse.quote(text, safe="")
