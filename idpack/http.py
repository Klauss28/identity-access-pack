"""Small JSON-over-HTTP helper. Plain http is allowed only to this computer, and redirects are not followed.

Whatever goes wrong between the question and a readable answer is an HttpError with one line of text.
"""

import json
import urllib.error
import urllib.parse
import urllib.request
from http.client import HTTPException

LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}


class HttpError(RuntimeError):
    """`status` is the server's answer, or 0 when there was none. `headers` are those of the answer."""

    def __init__(self, status: int, message: str, headers=None):
        super().__init__(message)
        self.status = status
        self.headers = headers if headers is not None else {}


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


_opener = urllib.request.build_opener(_NoRedirect)
# A proxy from the environment must never see what is meant for this computer, such as a password over plain http.
_local_opener = urllib.request.build_opener(_NoRedirect, urllib.request.ProxyHandler({}))


def check_url(url: str) -> str:
    parts = urllib.parse.urlsplit(url)
    if parts.scheme == "https" and parts.hostname:
        return url
    if parts.scheme == "http" and parts.hostname in LOCAL_HOSTS:
        return url
    raise ValueError(f"Use https. Plain http works only for this computer: {url}")


def request(
    method: str,
    url: str,
    *,
    token: str | None = None,
    form: dict | None = None,
    body=None,
    headers: dict | None = None,
    timeout: float = 30,
):
    """Send one request and return (parsed JSON or None, response headers)."""
    check_url(url)
    all_headers = {"Accept": "application/json", **(headers or {})}
    data = None
    if token:
        all_headers["Authorization"] = f"Bearer {token}"
    if form is not None:
        data = urllib.parse.urlencode(form).encode()
        all_headers["Content-Type"] = "application/x-www-form-urlencoded"
    elif body is not None:
        data = json.dumps(body).encode()
        all_headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=all_headers, method=method)
    parts = urllib.parse.urlsplit(url)
    where = parts.path
    opener = _local_opener if parts.hostname in LOCAL_HOSTS else _opener
    try:
        with opener.open(req, timeout=timeout) as response:
            status, answer_headers, raw = response.status, response.headers, response.read()
    except urllib.error.HTTPError as error:
        raise HttpError(
            error.code, f"{method} {where} answered {error.code}: {_detail(error)}", error.headers
        ) from None
    except urllib.error.URLError as error:
        raise HttpError(0, f"{method} {where} failed: {error.reason}") from None
    except TimeoutError:
        raise HttpError(0, f"{method} {where} failed: no full answer within {timeout:g} seconds") from None
    except (OSError, HTTPException):
        raise HttpError(0, f"{method} {where} failed: the connection broke before the full answer came") from None
    try:
        return (json.loads(raw) if raw.strip() else None), dict(answer_headers)
    except ValueError:
        raise HttpError(status, f"{method} {where} answered {status}, but not with JSON", answer_headers) from None


def _detail(error: urllib.error.HTTPError) -> str:
    """The start of an error page, when it can still be read."""
    try:
        return error.read()[:300].decode("utf-8", "replace")
    except (OSError, HTTPException):
        return "(the rest of the answer was lost)"
