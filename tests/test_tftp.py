"""TFTP: requests, paths, options, and a transfer's packets."""
from __future__ import annotations

import os
import struct

import pytest

from plugin_controller_pxe import tftp


def rrq(name: str, mode: str = "octet", **opts) -> bytes:
    body = name.encode() + b"\0" + mode.encode() + b"\0"
    for k, v in opts.items():
        body += k.encode() + b"\0" + str(v).encode() + b"\0"
    return struct.pack("!H", tftp.RRQ) + body


def ack(n: int) -> bytes:
    return struct.pack("!HH", tftp.ACK, n & 0xFFFF)


def test_a_read_request_and_its_options_are_read():
    r = tftp.parse_request(rrq("x64/ipxe.efi", "OCTET", blksize=1468, tsize=0))
    assert (r.filename, r.mode, r.options) == ("x64/ipxe.efi", "octet", {"blksize": "1468", "tsize": "0"})


@pytest.mark.parametrize("data, code", [
    (struct.pack("!H", tftp.WRQ) + b"a\0octet\0", tftp.ACCESS),
    (rrq("a", "mail"), tftp.ILLEGAL),
    (struct.pack("!H", tftp.RRQ) + b"a\0octet", tftp.ILLEGAL),
    (struct.pack("!H", 9) + b"a\0octet\0", tftp.ILLEGAL),
    (rrq("a") + b"blksize\0", tftp.ILLEGAL),
])
def test_writes_and_malformed_requests_are_refused(data, code):
    with pytest.raises(tftp.TftpRefused) as e:
        tftp.parse_request(data)
    assert e.value.code == code


@pytest.mark.parametrize("name, clean", [("/x64/ipxe.efi", "x64/ipxe.efi"), ("\\bios\\undionly.kpxe", "bios/undionly.kpxe"),
                                         ("./a//b", "a/b")])
def test_names_are_made_plain_paths(name, clean):
    assert tftp.clean_path(name) == clean


@pytest.mark.parametrize("name", ["../secret", "x64/../../secret", "C:/Windows/win.ini", "/", "a\0b"])
def test_a_name_that_leaves_the_root_is_refused(name):
    with pytest.raises(tftp.TftpRefused):
        tftp.clean_path(name)


def test_a_link_out_of_the_root_is_refused(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    (tmp_path / "secret").write_bytes(b"s")
    (root / "ok").write_bytes(b"o")
    assert tftp.under(root, "ok") == (root / "ok").resolve()
    try:
        os.symlink(tmp_path / "secret", root / "out")
    except (OSError, NotImplementedError):
        pytest.skip("this account cannot make a link")
    with pytest.raises(tftp.TftpRefused):
        tftp.under(root, "out")


def test_options_are_clamped_and_unknown_ones_ignored():
    granted, block, window, timeout = tftp.negotiate(
        {"blksize": "65464", "windowsize": "99", "timeout": "0", "tsize": "0", "multicast": ""}, 1234)
    assert granted == {"blksize": "1468", "windowsize": "16", "tsize": "1234"} and (block, window, timeout) == (1468, 16, 2)


def run(transfer, acks):
    """Every packet a transfer sends, answering each window's last block with an ACK."""
    sent = transfer.first()
    out = list(sent)
    for _ in range(acks):
        if transfer.done:
            break
        last = sent[-1]
        n = 0 if struct.unpack("!H", last[:2])[0] == tftp.OACK else struct.unpack("!H", last[2:4])[0]
        sent = transfer.on_ack(n)
        out += sent
    return out


def test_a_file_of_whole_blocks_ends_with_an_empty_block():
    data = bytes(range(256)) * 4  # 1024 = 2 blocks of 512
    t = tftp.Transfer(*tftp.bytes_reader(data)[:1], len(data), {})
    pkts = run(t, 10)
    assert [len(p) - 4 for p in pkts] == [512, 512, 0] and t.done
    assert b"".join(p[4:] for p in pkts) == data


def test_options_are_answered_first_then_windows_of_blocks():
    data = b"x" * 3000
    t = tftp.Transfer(*tftp.bytes_reader(data)[:1], len(data), {"blksize": "1000", "windowsize": "2", "tsize": "0"})
    first = t.first()
    assert first == [struct.pack("!H", tftp.OACK) + b"blksize\x001000\x00windowsize\x002\x00tsize\x003000\x00"]
    w1 = t.on_ack(0)
    assert [struct.unpack("!H", p[2:4])[0] for p in w1] == [1, 2]
    assert t.on_ack(1) == [t._data(2), t._data(3)]  # a partial window acknowledged: on from the next
    assert t.on_ack(0) == []  # an old ACK changes nothing
    w = t.on_ack(3)
    assert [len(p) - 4 for p in w] == [0] and t.on_ack(4) == [] and t.done


def test_block_numbers_roll_over_past_65535():
    size = 8 * 65540
    t = tftp.Transfer(lambda o, n: b"z" * min(n, size - o), size, {"blksize": "8"})
    pkts = run(t, 70000)
    numbers = [struct.unpack("!H", p[2:4])[0] for p in pkts[1:]]
    assert numbers[65534] == 65535 and numbers[65535] == 0 and t.done


def test_a_timeout_sends_the_window_again():
    t = tftp.Transfer(*tftp.bytes_reader(b"y" * 600)[:1], 600, {})
    assert t.resend() == t.window_from(1) == t.first()
    t.on_ack(1)
    assert t.resend() == [t._data(2)]
    w = tftp.Transfer(*tftp.bytes_reader(b"y" * 600)[:1], 600, {"windowsize": "2"})
    assert w.resend() == w.first() and w.first()[0][:2] == struct.pack("!H", tftp.OACK)  # before block 0's ACK
    w.on_ack(0)
    assert w.resend() == [w._data(1), w._data(2)]


class Sock:
    def __init__(self, replies):
        self.replies, self.sent = list(replies), []

    def settimeout(self, t):
        pass

    def sendto(self, data, to):
        self.sent.append((data, to))

    def recvfrom(self, n):
        r = self.replies.pop(0)
        if isinstance(r, Exception):
            raise r
        return r


def test_a_transfer_over_a_socket_ignores_strangers_and_survives_a_timeout():
    peer = ("192.0.2.9", 2000)
    t = tftp.Transfer(*tftp.bytes_reader(b"q" * 700)[:1], 700, {})
    s = Sock([TimeoutError(), (ack(1), ("192.0.2.66", 9)), (ack(1), peer), (ack(2), peer)])
    assert tftp.serve_transfer(s, peer, t)
    to_peer = [d for d, to in s.sent if to == peer]
    assert [struct.unpack("!H", d[2:4])[0] for d in to_peer] == [1, 1, 2]
    assert any(to == ("192.0.2.66", 9) and d[:2] == struct.pack("!H", tftp.ERROR) for d, to in s.sent)


def test_a_transfer_gives_up_after_its_retries():
    t = tftp.Transfer(*tftp.bytes_reader(b"q")[:1], 1, {})
    s = Sock([TimeoutError()] * (tftp.RETRIES + 1))
    assert not tftp.serve_transfer(s, ("192.0.2.9", 2000), t)
    assert len(s.sent) == tftp.RETRIES + 1
