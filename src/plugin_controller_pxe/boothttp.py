"""The boot path the Controller serves under its own port, 8780 (9780 in the Linux suite), at /pxe/ (D56: no port of
its own). Pure but for the files it opens: a request's path, query and Range header in, a Response out, which the
Controller's server writes. Read-only: GET and HEAD only, every file pinned (store.Store.pinned).

    /pxe/boot.ipxe                          the chain script (iPXE asks again with its MAC and architecture)
    /pxe/boot.ipxe?mac=&platform=&buildarch= the machine's own script (its image, or its group's menu)
    /pxe/files/<image>/<file>               an image's file (ranges: iPXE's sanboot reads an ISO by ranges)
    /pxe/files/_tools/wimboot               wimboot, for Windows images
    /pxe/tftp/<path>                        the TFTP root over HTTP, for UEFI HTTP boot clients (grub.cfg made here)"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import parse_qs, unquote

from . import scripts
from .model import Model, ModelError, mac_of
from .store import NotPinned, Store
from .tftp import TftpRefused, clean_path

PREFIX = "/pxe"
RANGE = re.compile(r"^bytes=(\d*)-(\d*)$")
GRUB_MAC = re.compile(r"^grub\.cfg-01-([0-9a-f]{2}(?:-[0-9a-f]{2}){5})$")
TEXT = "text/plain; charset=utf-8"
BINARY = "application/octet-stream"


@dataclass(frozen=True)
class Response:
    status: int
    type: str = TEXT
    body: bytes = b""
    path: Path | None = None  # a file to send from `start`, `length` bytes
    start: int = 0
    length: int = 0
    headers: tuple[tuple[str, str], ...] = field(default=())


def _text(status: int, words: str) -> Response:
    return Response(status, TEXT, (words.rstrip("\n") + "\n").encode("utf-8"))


@dataclass(frozen=True)
class Context:
    model: Model
    store: Store | None
    pins: dict  # store-relative path -> sha256 (the boot programs, wimboot)
    server: str  # this machine's address on the boot network
    port: int  # the Controller's port

    @property
    def base(self) -> str:
        return f"http://{self.server}:{self.port}{PREFIX}"


def virtual(ctx: Context, rel: str) -> bytes | None:
    """A file made here rather than read: GRUB's configs (Secure Boot clients ask for them by TFTP or HTTP)."""
    name = rel.rsplit("/", 1)[-1]
    m = GRUB_MAC.match(name)
    if m:
        return scripts.grub_config(ctx.model, m.group(1).replace("-", ":"), ctx.server, ctx.port).encode()
    if name == "grub.cfg":
        return scripts.grub_config(ctx.model, "", ctx.server, ctx.port).encode()
    return None


def _file(path: Path, range_header: str | None) -> Response:
    size = path.stat().st_size
    if not range_header:
        return Response(200, BINARY, path=path, start=0, length=size, headers=(("Accept-Ranges", "bytes"),))
    m = RANGE.match(range_header.strip())
    if not m or (not m.group(1) and not m.group(2)):
        return Response(416, headers=(("Content-Range", f"bytes */{size}"),))
    if m.group(1):
        start = int(m.group(1))
        end = min(int(m.group(2)), size - 1) if m.group(2) else size - 1
    else:  # the last N bytes
        start, end = max(0, size - int(m.group(2))), size - 1
    if start >= size or end < start:
        return Response(416, headers=(("Content-Range", f"bytes */{size}"),))
    return Response(206, BINARY, path=path, start=start, length=end - start + 1,
                    headers=(("Accept-Ranges", "bytes"), ("Content-Range", f"bytes {start}-{end}/{size}")))


def handle(ctx: Context, method: str, path: str, query: str = "", range_header: str | None = None,
           served=None) -> Response:
    """The answer to one request. `served(mac)` is called when a machine was handed its boot (a "boot once" machine
    then goes back to its local disk)."""
    if method not in ("GET", "HEAD"):
        return Response(405, headers=(("Allow", "GET, HEAD"),))
    path = unquote(path)
    if path != PREFIX and not path.startswith(PREFIX + "/"):
        return _text(404, "not the boot path")
    rest = path[len(PREFIX):].lstrip("/")
    if rest == "boot.ipxe":
        q = parse_qs(query)
        mac = (q.get("mac") or [""])[0]
        if not mac:
            return _text(200, scripts.chain_script(ctx.base))
        try:
            mac = mac_of(mac)
        except ModelError as e:
            return _text(400, str(e))
        arch = scripts.arch_of((q.get("platform") or [""])[0], (q.get("buildarch") or [""])[0])
        text = scripts.ipxe_script(ctx.model, mac, arch, ctx.base)
        if served is not None and scripts.offers(ctx.model, mac, arch):
            served(mac)
        return _text(200, text)
    if ctx.store is None:
        return _text(503, "the store folder is not set (PXE_STORE)")
    try:
        if rest == "files/_tools/wimboot":
            return _file(ctx.store.pinned("tools/wimboot", ctx.pins.get("tools/wimboot")), range_header)
        if rest.startswith("files/"):
            parts = rest.split("/")
            if len(parts) != 3:
                return _text(404, "files/<image>/<file>")
            img = ctx.model.image(parts[1])
            f = img.file(parts[2]) if img else None
            if f is None:
                return _text(404, f"no file {parts[2]} in image {parts[1]}")
            if f.remote:
                return _text(404, f"{f.name} is not served here: the client reads it from {f.url}")
            return _file(ctx.store.pinned(f"images/{img.name}/{f.name}", f.sha256), range_header)
        if rest.startswith("tftp/"):
            rel = clean_path(rest[len("tftp/"):])
            made = virtual(ctx, rel)
            if made is not None:
                return _text(200, made.decode())
            return _file(ctx.store.pinned(f"tftp/{rel}", ctx.pins.get(f"tftp/{rel}")), range_header)
    except TftpRefused as e:
        return _text(404 if e.code == 1 else 403, str(e))
    except NotPinned as e:
        return _text(409, str(e))
    return _text(404, "nothing at this path")
