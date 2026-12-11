"""Nothing in these tests reaches the network, starts a process or touches the user's environment: a socket is the
FakeSocket's (no real one is bound, sent from or connected), a fetch is a stand-in opener's, the login keeps its pairs
in a dict, and no listener thread may be left after a test."""
from __future__ import annotations

import io
import queue
import socket
import subprocess
import threading
import urllib.request

import pytest

from liminal_libs.apps import authorization
from liminal_libs.apps.authorization import EnvironmentLogin
from liminal_libs.sources import plugin as plugin_mod

import plugin_controller_pxe as module


@pytest.fixture(autouse=True)
def nothing_real(monkeypatch):
    def refused(*a, **k):
        __tracebackhide__ = True
        raise AssertionError("a test reached for a real socket, process, address or the user's environment")
    monkeypatch.setattr(subprocess, "run", refused)
    monkeypatch.setattr(subprocess, "Popen", refused)
    monkeypatch.setattr(socket, "create_connection", refused)
    monkeypatch.setattr(socket.socket, "bind", refused)
    monkeypatch.setattr(socket.socket, "connect", refused)
    monkeypatch.setattr(socket.socket, "sendto", refused)
    monkeypatch.setattr(urllib.request, "urlopen", refused)
    monkeypatch.setattr(authorization, "lent_login", refused)
    monkeypatch.setattr(plugin_mod, "lent_login", refused, raising=False)
    yield
    left = [t.name for t in threading.enumerate() if t.name.startswith("pxe-")]
    assert not left, f"listener threads left running: {left}"


class FakeSocket:
    """A UDP socket that binds nothing: what it is sent is recorded; what it receives comes from `inbox` (data, src);
    an empty inbox times out (as a real one's timeout would)."""

    made: list["FakeSocket"] = []

    def __init__(self, *a, **k):
        self.inbox: queue.Queue = queue.Queue()
        self.sent: list[tuple[bytes, tuple]] = []
        self.bound = None
        self.timeout = None
        self.closed = False
        self.options = {}
        FakeSocket.made.append(self)

    def setsockopt(self, level, name, value):
        self.options[name] = value

    def bind(self, addr):
        self.bound = addr

    def settimeout(self, t):
        self.timeout = t

    def sendto(self, data, to):
        if self.closed:
            raise OSError("closed")
        self.sent.append((bytes(data), tuple(to)))

    def recvfrom(self, n):
        if self.closed:
            raise OSError("closed")
        try:
            item = self.inbox.get(timeout=min(self.timeout or 0.05, 0.05))
        except queue.Empty:
            raise TimeoutError from None
        if isinstance(item, Exception):
            raise item
        return item

    def close(self):
        self.closed = True


@pytest.fixture
def fake_sockets():
    FakeSocket.made = []
    return FakeSocket


class Opener:
    """urlopen's shape over a dict of url -> bytes; every url asked is recorded."""

    def __init__(self, files: dict[str, bytes]):
        self.files, self.asked = files, []

    def __call__(self, url, timeout=None):
        self.asked.append(url)
        if url not in self.files:
            raise OSError(f"404 {url}")
        return io.BytesIO(self.files[url])


@pytest.fixture
def login():
    return EnvironmentLogin(env={})


@pytest.fixture
def plugin(login, fake_sockets):
    p = module.PxePlugin(socket_factory=fake_sockets, opener=Opener({}), platform="win32")
    p.attach(None, login)
    yield p
    p.detach()
