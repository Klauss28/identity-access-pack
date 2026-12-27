import importlib.util
import json
import socket
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from idpack import http, page, secret
from idpack.__main__ import main
from idpack.kc import KeycloakAdmin, ReadOnly


@pytest.fixture
def server():
    seen = []

    class Handler(BaseHTTPRequestHandler):
        def _answer(self, status, body, headers=()):
            data = json.dumps(body).encode()
            self.send_response(status)
            for name, value in headers:
                self.send_header(name, value)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_POST(self):
            size = int(self.headers.get("Content-Length", 0))
            seen.append(("POST", self.path, self.rfile.read(size).decode()))
            self._answer(200, {"access_token": "t", "expires_in": 60})

        def do_GET(self):
            seen.append(("GET", self.path, self.headers.get("Authorization")))
            if self.path.startswith("/away"):
                return self._answer(302, {}, [("Location", "https://example.test/")])
            if "first=0" in self.path:
                return self._answer(200, [{"id": 1}, {"id": 2}])
            return self._answer(200, [{"id": 3}])

        def log_message(self, *args):
            pass

    httpd = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{httpd.server_port}", seen
    httpd.shutdown()
    httpd.server_close()


def test_help_and_unknown_command(capsys):
    assert main([]) == 0
    assert "report" in capsys.readouterr().out
    assert main(["nonsense"]) == 2


def test_plain_http_only_to_this_computer():
    http.check_url("https://sso.example.test")
    http.check_url("http://127.0.0.1:8180")
    for bad in ("http://sso.example.test", "file:///etc/passwd", "http://localhost.example.test"):
        with pytest.raises(ValueError):
            http.check_url(bad)


def test_client_reads_pages_and_signs_in_once(server):
    url, seen = server
    client = KeycloakAdmin(url, "klinika demo", username="admin", password="x")
    assert [item["id"] for item in client.get_all("users", page=2)] == [1, 2, 3]
    assert [entry[0] for entry in seen] == ["POST", "GET", "GET"]
    assert seen[0][1].startswith("/realms/master/")
    assert seen[1][1].startswith("/admin/realms/klinika%20demo/users?")
    assert seen[1][2] == "Bearer t"


def test_client_refuses_to_write_by_default(server):
    url, seen = server
    client = KeycloakAdmin(url, "demo", username="admin", password="x")
    with pytest.raises(ReadOnly):
        client.write("DELETE", "users/1")
    assert seen == []


def test_redirects_are_not_followed(server):
    url, _ = server
    with pytest.raises(http.HttpError) as error:
        http.request("GET", url + "/away", token="secret")
    assert error.value.status == 302


def answer_once(data: bytes, wait: threading.Event | None = None) -> str:
    """A server for one question: it sends these bytes and hangs up, or first waits."""
    listener = socket.create_server(("127.0.0.1", 0))

    def serve():
        with listener, listener.accept()[0] as connection:
            connection.recv(65536)
            connection.sendall(data)
            if wait:
                wait.wait(10)

    threading.Thread(target=serve, daemon=True).start()
    return f"http://127.0.0.1:{listener.getsockname()[1]}/here"


HEAD = b"HTTP/1.1 200 OK\r\nContent-Length: "


@pytest.mark.parametrize(
    ("data", "status", "text"),
    [
        (b"", 0, "the connection broke"),
        (HEAD + b"50\r\n\r\n[1,", 0, "the connection broke"),
        (b"nonsense\r\n\r\n", 0, "the connection broke"),
        (HEAD + b"6\r\n\r\n<html>", 200, "not with JSON"),
        (HEAD + b"2\r\n\r\n\xff\xfe", 200, "not with JSON"),
        (b"HTTP/1.1 500 No\r\nContent-Length: 50\r\n\r\nhalf", 500, "answered 500"),
    ],
)
def test_broken_answers_are_one_clear_line(data, status, text):
    with pytest.raises(http.HttpError) as error:
        http.request("GET", answer_once(data))
    assert error.value.status == status
    assert text in str(error.value) and "\n" not in str(error.value)


@pytest.mark.parametrize("data", [b"", HEAD + b"50\r\n\r\n[1,"])
def test_a_slow_answer_is_one_clear_line(data):
    done = threading.Event()
    try:
        with pytest.raises(http.HttpError, match="no full answer within 0.3 seconds") as error:
            http.request("GET", answer_once(data, done), timeout=0.3)
        assert error.value.status == 0
    finally:
        done.set()


def test_an_error_keeps_the_headers_of_the_answer():
    url = answer_once(b"HTTP/1.1 429 Slow\r\nretry-after: 7\r\nContent-Length: 0\r\n\r\n")
    with pytest.raises(http.HttpError) as error:
        http.request("GET", url)
    assert error.value.headers.get("Retry-After") == "7"
    assert http.HttpError(0, "x").headers.get("Retry-After") is None


def test_this_computer_is_never_asked_through_a_proxy(server, monkeypatch):
    url, seen = server
    for name in ("HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"):
        monkeypatch.setenv(name, "http://127.0.0.1:9")
    for name in ("NO_PROXY", "no_proxy"):
        monkeypatch.delenv(name, raising=False)
    # The proxy settings are read when the module is loaded, so load a second copy of it now.
    spec = importlib.util.spec_from_file_location("http_with_proxy", http.__file__)
    fresh = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(fresh)
    fresh.request("POST", url + "/token", form={"password": "x"})
    assert seen == [("POST", "/token", "password=x")]


def test_secret_from_environment_and_without_a_terminal(monkeypatch):
    monkeypatch.setenv("IDPACK_TEST", "typed")
    assert secret.ask("IDPACK_TEST", "Password") == "typed"
    monkeypatch.delenv("IDPACK_TEST")
    monkeypatch.setattr("sys.stdin", None)
    with pytest.raises(secret.MissingSecret):
        secret.ask("IDPACK_TEST", "Password")


def test_page_is_one_file_and_escapes_the_title():
    result = page.document("<b>", page.esc('<script>"'))
    assert "<title>&lt;b&gt;</title>" in result
    assert "&lt;script&gt;&quot;" in result
    assert "http://" not in result and "https://" not in result


def test_no_waiting_for_a_password_when_nobody_can_type():
    code = "from idpack import secret; secret.ask('IDPACK_NOT_SET', 'Password')"
    run = subprocess.run(
        [sys.executable, "-c", code], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30
    )
    assert run.returncode == 1
    assert "Set IDPACK_NOT_SET" in run.stderr


def test_a_sign_in_answer_without_a_token_is_one_clear_line(monkeypatch):
    for answer in ({}, None, ["x"]):
        monkeypatch.setattr(http, "request", lambda *args, answer=answer, **kwargs: (answer, {}))
        with pytest.raises(http.HttpError, match="no access token"):
            KeycloakAdmin("http://localhost:1", "r", username="u", password="p").get("users")
