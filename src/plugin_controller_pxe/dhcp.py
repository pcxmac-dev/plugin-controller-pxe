"""proxyDHCP: the boot file for PXE clients, and nothing else (pure: bytes in, bytes and an address out).

The network's own DHCP server (the router, later the Controller's DHCP plugin) gives every machine its address. Beside
it, this answers PXE clients only (Intel's PXE 2.1 specification, §2.2 "proxyDHCP"; RFC 2131 for the packet, RFC 2132
for the options, RFC 4578 for options 93, 94 and 97):

- on UDP 67, a DISCOVER from a client whose option 60 starts with "PXEClient" (or "HTTPClient", UEFI HTTP boot) is
  answered with an OFFER that gives no address (yiaddr 0.0.0.0): only the server (option 54, siaddr), the boot file
  (the `file` field and option 67) and PXE's vendor options (43: discovery control 8, "the boot file is in this
  reply", so the client goes straight to TFTP);
- on UDP 4011, a REQUEST is answered with an ACK of the same, to the address and port it came from.

What is never answered: anything not a BOOTP request on Ethernet, anything without the PXE vendor class, a MAC not
allowed (only the listed machines' unless "answer any" is set), an architecture nothing here boots. Each refusal is
said in words (`Refused`) for the plugin's page, never sent."""
from __future__ import annotations

import ipaddress
import struct
from dataclasses import dataclass

from . import arch as archmod

COOKIE = b"\x63\x82\x53\x63"
HEADER = struct.Struct("!BBBB4sHH4s4s4s4s16s64s128s")  # 236 bytes, RFC 2131 §2
MIN_REPLY = 300  # BOOTP's smallest message (RFC 1542 §2.1)
DISCOVER, OFFER, REQUEST, ACK, INFORM = 1, 2, 3, 5, 8
SERVER_PORT, CLIENT_PORT, PROXY_PORT = 67, 68, 4011
PXE, HTTP = b"PXEClient", b"HTTPClient"
DISCOVERY_CONTROL_BOOT_FILE = 8  # PXE vendor option 6, bit 3: the boot file is in this reply, no boot server discovery
BROADCAST = "255.255.255.255"


class Refused(Exception):
    """Why a packet is not answered, in words (kept for the page, never sent)."""


@dataclass(frozen=True)
class Packet:
    op: int
    htype: int
    hlen: int
    xid: bytes
    secs: int
    flags: int
    ciaddr: str
    giaddr: str
    chaddr: bytes
    options: dict[int, bytes]

    @property
    def mac(self) -> str:
        return ":".join(f"{b:02x}" for b in self.chaddr[:6])

    @property
    def kind(self) -> int:
        v = self.options.get(53, b"")
        return v[0] if v else 0


def parse(data: bytes) -> Packet:
    """A DHCP packet's fields and options (pad, end and option overload handled; a malformed one is Refused)."""
    if len(data) < HEADER.size + len(COOKIE):
        raise Refused(f"too short for DHCP ({len(data)} bytes)")
    op, htype, hlen, _hops, xid, secs, flags, ciaddr, _yi, _si, giaddr, chaddr, sname, file = HEADER.unpack_from(data)
    if data[HEADER.size:HEADER.size + 4] != COOKIE:
        raise Refused("no DHCP magic cookie (a plain BOOTP request)")
    options = _options(data[HEADER.size + 4:])
    overload = options.get(52, b"\x00")[0] if options.get(52) else 0
    if overload & 1:
        options = {**_options(file), **options}
    if overload & 2:
        options = {**_options(sname), **options}
    return Packet(op, htype, hlen, xid, secs, flags, str(ipaddress.IPv4Address(ciaddr)),
                  str(ipaddress.IPv4Address(giaddr)), chaddr, options)


def _options(raw: bytes) -> dict[int, bytes]:
    out: dict[int, bytes] = {}
    i = 0
    while i < len(raw):
        code = raw[i]
        if code == 0:
            i += 1
            continue
        if code == 255:
            break
        if i + 1 >= len(raw):
            raise Refused("an option cut short")
        n = raw[i + 1]
        if i + 2 + n > len(raw):
            raise Refused(f"option {code} longer than the packet")
        out[code] = out.get(code, b"") + raw[i + 2:i + 2 + n]  # RFC 3396: a repeated option is concatenated
        i += 2 + n
    return out


def _opt(code: int, value: bytes) -> bytes:
    out = b""
    for i in range(0, max(len(value), 1), 255):  # RFC 3396: a long option split
        part = value[i:i + 255]
        out += bytes((code, len(part))) + part
    return out


@dataclass(frozen=True)
class Config:
    server: str  # this machine's address on the boot network (option 54, siaddr, the TFTP server)
    http_base: str  # http://server:8780/pxe
    allowed: frozenset[str]  # MACs answered (aa:bb:..)
    answer_any: bool = False  # every PXE client, listed or not
    secure_boot: object = None  # mac -> bool (the model's), None: never
    next_server: str = ""  # another machine's TFTP server holding the boot programs ("": this plugin's own)


@dataclass(frozen=True)
class Reply:
    data: bytes
    to: tuple[str, int]
    mac: str
    boot_file: str


def answer(data: bytes, port: int, source: tuple[str, int], config: Config) -> Reply:
    """The reply to a packet that came to `port` (67 or 4011) from `source`; Refused (in words) when none is due."""
    p = parse(data)
    if p.op != 1 or p.htype != 1 or p.hlen != 6:
        raise Refused("not a BOOTP request from an Ethernet client")
    vendor = p.options.get(60, b"")
    if not (vendor.startswith(PXE) or vendor.startswith(HTTP)):
        raise Refused(f"{p.mac}: not a PXE client (no PXEClient vendor class)")
    if port == SERVER_PORT and p.kind != DISCOVER:
        raise Refused(f"{p.mac}: message type {p.kind} on 67: only a DISCOVER is answered there")
    if port == PROXY_PORT and p.kind not in (REQUEST, INFORM):
        raise Refused(f"{p.mac}: message type {p.kind} on 4011: only a REQUEST is answered there")
    if port not in (SERVER_PORT, PROXY_PORT):
        raise Refused(f"port {port} is not proxyDHCP's")
    if not config.answer_any and p.mac not in config.allowed:
        raise Refused(f"{p.mac}: not a listed machine (answer any is off)")
    client = archmod.client_of(p.options)
    if client is None:
        raise Refused(f"{p.mac}: architecture {p.options.get(93, b'').hex() or '?'} is not one booted here")
    sb = bool(config.secure_boot(p.mac)) if callable(config.secure_boot) else False
    boot = archmod.boot_file(client, sb, config.http_base)
    raw_boot = boot.encode("ascii")
    if len(raw_boot) > 127:
        raise Refused(f"{p.mac}: the boot file's name is longer than the file field (127 bytes)")
    server = ipaddress.IPv4Address(config.server).packed
    tftp_host = config.next_server or config.server
    boot_server = ipaddress.IPv4Address(tftp_host).packed
    reply_kind = OFFER if port == SERVER_PORT else ACK
    header = HEADER.pack(2, 1, 6, 0, p.xid, 0, p.flags, b"\0" * 4, b"\0" * 4, boot_server,
                         ipaddress.IPv4Address(p.giaddr).packed, p.chaddr,
                         tftp_host.encode("ascii"), raw_boot)
    opts = _opt(53, bytes((reply_kind,))) + _opt(54, server)
    opts += _opt(60, HTTP if client.http else PXE)
    if 97 in p.options:
        opts += _opt(97, p.options[97])  # the client's GUID, echoed (PXE 2.1 asks for it)
    opts += _opt(66, tftp_host.encode("ascii")) + _opt(67, raw_boot)
    if not client.http:
        opts += _opt(43, bytes((6, 1, DISCOVERY_CONTROL_BOOT_FILE, 255)))
    body = header + COOKIE + opts + b"\xff"
    body += b"\0" * max(0, MIN_REPLY - len(body))
    if port == PROXY_PORT:
        to = source
    elif p.giaddr != "0.0.0.0":
        to = (p.giaddr, SERVER_PORT)  # through a relay
    else:
        to = (BROADCAST, CLIENT_PORT)  # the client has no address yet
    return Reply(body, to, p.mac, boot)


def request(mac: str, kind: int = DISCOVER, arch_code: int = 0, vendor: bytes = PXE + b":Arch:00000:UNDI:002001",
            user_class: bytes = b"", guid: bytes = b"", giaddr: str = "0.0.0.0", xid: bytes = b"\x01\x02\x03\x04") -> bytes:
    """A client's packet as firmware sends it (for the tests, and for the page's dry run of an answer)."""
    chaddr = bytes.fromhex(mac.replace(":", "")) + b"\0" * 10
    header = HEADER.pack(1, 1, 6, 0, xid, 0, 0x8000, b"\0" * 4, b"\0" * 4, b"\0" * 4,
                         ipaddress.IPv4Address(giaddr).packed, chaddr, b"", b"")
    opts = _opt(53, bytes((kind,))) + _opt(60, vendor) + _opt(93, arch_code.to_bytes(2, "big"))
    if user_class:
        opts += _opt(77, user_class)
    if guid:
        opts += _opt(97, b"\x00" + guid)
    return header + COOKIE + opts + b"\xff"
