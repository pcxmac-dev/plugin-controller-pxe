"""A read-only TFTP server's parts (RFC 1350; options RFC 2347, blksize 2348, timeout and tsize 2349, windowsize
7440). Pure where it can be: the request's parsing, the path's check and the transfer's packets are plain functions and
a state machine; only `serve_transfer` touches a socket, one handed to it.

What it refuses: any write (WRQ: "access violation"), a mode other than octet or netascii, a path that leaves its root
(.., an absolute path, a drive, a link out), a file the resolver does not offer. A transfer is a new socket of its own
(RFC 1350 §4: the server's transfer identifier is a new port), sends a window of blocks, and gives up after RETRIES
timeouts in a row."""
from __future__ import annotations

import os
import struct
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

RRQ, WRQ, DATA, ACK, ERROR, OACK = 1, 2, 3, 4, 5, 6
NOT_FOUND, ACCESS, ILLEGAL, OPTION_REFUSED = 1, 2, 4, 8
DEFAULT_BLOCK, MIN_BLOCK, MAX_BLOCK = 512, 8, 1468  # 1468: one Ethernet frame (RFC 2348 allows up to 65464)
MAX_WINDOW = 16
MIN_TIMEOUT, MAX_TIMEOUT, DEFAULT_TIMEOUT = 1, 255, 2
RETRIES = 5
MAX_FILE = 4 * 2**30  # the largest file offered over TFTP (an ISO goes over HTTP)


class TftpRefused(Exception):
    def __init__(self, code: int, words: str):
        super().__init__(words)
        self.code = code


@dataclass(frozen=True)
class Request:
    op: int
    filename: str
    mode: str
    options: dict[str, str]


def parse_request(data: bytes) -> Request:
    if len(data) < 4:
        raise TftpRefused(ILLEGAL, "too short")
    op = struct.unpack("!H", data[:2])[0]
    if op == WRQ:
        raise TftpRefused(ACCESS, "this server only reads: no writes")
    if op != RRQ:
        raise TftpRefused(ILLEGAL, f"opcode {op} is not a read request")
    parts = data[2:].split(b"\0")
    if len(parts) < 3 or parts[-1] != b"":
        raise TftpRefused(ILLEGAL, "a request's strings end with a zero byte")
    try:
        words = [p.decode("ascii") for p in parts[:-1]]
    except UnicodeDecodeError:
        raise TftpRefused(ILLEGAL, "a request is ASCII") from None
    filename, mode = words[0], words[1].lower()
    if mode not in ("octet", "netascii"):
        raise TftpRefused(ILLEGAL, f"mode {mode!r}: octet or netascii only")
    rest = words[2:]
    if len(rest) % 2:
        raise TftpRefused(ILLEGAL, "an option without its value")
    options = {rest[i].lower(): rest[i + 1] for i in range(0, len(rest), 2)}
    return Request(op, filename, mode, options)


def clean_path(filename: str) -> str:
    """The requested name as a path under the root ("x64/ipxe.efi"), or TftpRefused. Firmware sends both / and \\."""
    name = filename.replace("\\", "/")
    if "\0" in name or ":" in name or not name.strip("/"):
        raise TftpRefused(ACCESS, f"{filename!r} is not a file under the root")
    parts = [p for p in PurePosixPath(name.lstrip("/")).parts if p not in ("", ".")]
    if any(p == ".." for p in parts) or not parts:
        raise TftpRefused(ACCESS, f"{filename!r} leaves the root")
    return "/".join(parts)


def under(root: Path, rel: str) -> Path:
    """The file `rel` names under `root`, resolved (links followed) and still under it; TftpRefused otherwise."""
    base = root.resolve()
    path = (base / rel).resolve()
    if path != base and base not in path.parents:
        raise TftpRefused(ACCESS, f"{rel} leaves the root")
    if not path.is_file():
        raise TftpRefused(NOT_FOUND, f"{rel}: no such file")
    return path


def negotiate(asked: dict[str, str], size: int) -> tuple[dict[str, str], int, int, int]:
    """The options granted (blksize, windowsize, timeout, tsize; any other ignored, RFC 2347) and the block size,
    window and timeout used."""
    granted: dict[str, str] = {}
    block, window, timeout = DEFAULT_BLOCK, 1, DEFAULT_TIMEOUT
    if "blksize" in asked:
        try:
            block = max(MIN_BLOCK, min(MAX_BLOCK, int(asked["blksize"])))
            granted["blksize"] = str(block)
        except ValueError:
            pass
    if "windowsize" in asked:
        try:
            window = max(1, min(MAX_WINDOW, int(asked["windowsize"])))
            granted["windowsize"] = str(window)
        except ValueError:
            pass
    if "timeout" in asked:
        try:
            t = int(asked["timeout"])
            if MIN_TIMEOUT <= t <= MAX_TIMEOUT:
                timeout = t
                granted["timeout"] = str(t)
        except ValueError:
            pass
    if "tsize" in asked:
        granted["tsize"] = str(size)
    return granted, block, window, timeout


def error(code: int, words: str) -> bytes:
    return struct.pack("!HH", ERROR, code) + words.encode("ascii", "replace")[:200] + b"\0"


def oack(granted: dict[str, str]) -> bytes:
    return struct.pack("!H", OACK) + b"".join(k.encode() + b"\0" + v.encode() + b"\0" for k, v in granted.items())


class Transfer:
    """One file sent: the packets to send, given the ACKs that come back. `read(offset, n)` gives the file's bytes.

    Blocks are numbered from 1 and wrap past 65535 to 0 (the rollover most clients follow). The last block is shorter
    than the block size; a file that is a whole number of blocks ends with an empty one."""

    def __init__(self, read, size: int, asked: dict[str, str]):
        self.read, self.size = read, size
        self.granted, self.block, self.window, self.timeout = negotiate(asked, size)
        self.blocks = size // self.block + 1  # the last one short (maybe empty)
        self.acked = 0  # blocks acknowledged, counted (not wrapped)
        self.started = not self.granted  # the OACK acknowledged (block 0), or none was due
        self.done = False

    def _data(self, n: int) -> bytes:  # n counted from 1, unwrapped
        chunk = self.read((n - 1) * self.block, self.block)
        return struct.pack("!HH", DATA, n & 0xFFFF) + chunk

    def first(self) -> list[bytes]:
        """What goes first: the OACK when options were granted (the client ACKs block 0), else the first window."""
        return [oack(self.granted)] if self.granted else self.window_from(1)

    def window_from(self, n: int) -> list[bytes]:
        return [self._data(i) for i in range(n, min(n + self.window, self.blocks + 1))]

    def on_ack(self, block: int) -> list[bytes]:
        """The client acknowledged `block` (wrapped): the next window, [] when the transfer is done or the ACK is an old
        one (a duplicate is ignored: RFC 1350's sorcerer's apprentice)."""
        if self.done:
            return []
        # unwrap: the acknowledged block is the one at or after self.acked, within a window
        for n in range(self.acked, self.acked + self.window + 1):
            if n & 0xFFFF == block:
                break
        else:
            return []
        if n < self.acked:
            return []
        self.acked = n
        self.started = True
        if n >= self.blocks:
            self.done = True
            return []
        return self.window_from(n + 1)

    def resend(self) -> list[bytes]:
        """A timeout: the window after the last acknowledged block again (or the OACK, before block 0's ACK)."""
        if self.done:
            return []
        if not self.started:
            return [oack(self.granted)]
        return self.window_from(self.acked + 1)


def file_reader(path: Path):
    """A read(offset, n) over a file opened once, and its closer."""
    f = open(path, "rb")  # noqa: SIM115 - closed by the transfer's end

    def read(offset: int, n: int) -> bytes:
        f.seek(offset)
        return f.read(n)

    return read, f.close


def bytes_reader(data: bytes):
    return (lambda offset, n: data[offset:offset + n]), (lambda: None)


def serve_transfer(sock, peer: tuple[str, int], transfer: Transfer, stopping=lambda: False) -> bool:
    """Send `transfer` to `peer` over `sock` (its own socket, already bound to a new port): whether it finished. Packets
    from anyone but `peer` are answered with an error and otherwise ignored (RFC 1350 §4); an old ACK is waited past."""
    sock.settimeout(transfer.timeout)
    pending = transfer.first()
    misses = 0
    while not transfer.done and not stopping():
        for pkt in pending:
            sock.sendto(pkt, peer)
        pending = []
        try:
            data, src = sock.recvfrom(4 + MAX_BLOCK)
        except TimeoutError:
            misses += 1
            if misses > RETRIES:
                return False
            pending = transfer.resend()
            continue
        except OSError:
            return False
        if src != peer:
            sock.sendto(error(5, "unknown transfer ID"), src)
            continue
        op = struct.unpack("!H", data[:2])[0] if len(data) >= 2 else 0
        if op == ACK and len(data) >= 4:
            misses = 0
            pending = transfer.on_ack(struct.unpack("!H", data[2:4])[0])
        elif op == ERROR:
            return False  # the client gave up (or refused an option)
    return transfer.done


def size_of(path: Path) -> int:
    n = os.path.getsize(path)
    if n > MAX_FILE:
        raise TftpRefused(ACCESS, f"{path.name} is larger than TFTP offers here: it is served over HTTP")
    return n
