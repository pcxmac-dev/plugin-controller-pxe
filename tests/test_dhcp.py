"""proxyDHCP: who is answered, with what, and to where; and who is not."""
from __future__ import annotations

import ipaddress

import pytest

from plugin_controller_pxe import dhcp

from helpers import MAC_A, MAC_C

SERVER = "192.0.2.5"
BASE = f"http://{SERVER}:8780/pxe"


def config(**over):
    base = dict(server=SERVER, http_base=BASE, allowed=frozenset({MAC_A, MAC_C}), answer_any=False,
                secure_boot=lambda mac: mac == MAC_C)
    base.update(over)
    return dhcp.Config(**base)


def test_a_bios_discover_gets_an_offer_with_no_address_only_the_boot_file():
    r = dhcp.answer(dhcp.request(MAC_A, arch_code=0, guid=b"G" * 16), 67, ("0.0.0.0", 68), config())
    assert r.to == ("255.255.255.255", 68) and r.boot_file == "bios/undionly.kpxe" and r.mac == MAC_A
    p = dhcp.parse(r.data)
    assert p.op == 2 and p.xid == b"\x01\x02\x03\x04" and p.kind == dhcp.OFFER
    assert r.data[16:20] == b"\0\0\0\0"  # yiaddr: no address given
    assert r.data[20:24] == ipaddress.IPv4Address(SERVER).packed  # siaddr
    assert r.data[108:108 + 19] == b"bios/undionly.kpxe\0"  # the file field
    assert p.options[54] == ipaddress.IPv4Address(SERVER).packed and p.options[60] == b"PXEClient"
    assert p.options[67] == b"bios/undionly.kpxe" and p.options[66] == SERVER.encode()
    assert p.options[43] == bytes((6, 1, 8, 255)) and p.options[97] == b"\x00" + b"G" * 16
    assert len(r.data) >= dhcp.MIN_REPLY


@pytest.mark.parametrize("code, mac, file", [
    (7, MAC_A, "x64/ipxe.efi"), (9, MAC_A, "x64/ipxe.efi"), (11, MAC_A, "arm64/ipxe.efi"),
    (7, MAC_C, "x64/shimx64.efi"), (11, MAC_C, "arm64/shimaa64.efi"), (0, MAC_C, "bios/undionly.kpxe"),
])
def test_uefi_clients_get_ipxe_and_secure_boot_ones_the_distros_shim(code, mac, file):
    assert dhcp.answer(dhcp.request(mac, arch_code=code), 67, ("0.0.0.0", 68), config()).boot_file == file


def test_an_ipxe_client_gets_the_boot_script_address():
    r = dhcp.answer(dhcp.request(MAC_A, arch_code=7, user_class=b"iPXE"), 67, ("0.0.0.0", 68), config())
    assert r.boot_file == f"{BASE}/boot.ipxe"


def test_a_uefi_http_boot_client_gets_an_address_and_no_pxe_vendor_options():
    r = dhcp.answer(dhcp.request(MAC_A, arch_code=16, vendor=b"HTTPClient:Arch:00016"), 67, ("0.0.0.0", 68), config())
    p = dhcp.parse(r.data)
    assert r.boot_file == f"{BASE}/tftp/x64/ipxe.efi" and p.options[60] == b"HTTPClient" and 43 not in p.options


def test_on_4011_a_request_is_acked_to_where_it_came_from():
    r = dhcp.answer(dhcp.request(MAC_A, kind=dhcp.REQUEST, arch_code=7), 4011, ("192.0.2.77", 4011), config())
    assert dhcp.parse(r.data).kind == dhcp.ACK and r.to == ("192.0.2.77", 4011)


def test_through_a_relay_the_offer_goes_to_the_relay():
    r = dhcp.answer(dhcp.request(MAC_A, giaddr="198.51.100.1"), 67, ("198.51.100.1", 67), config())
    assert r.to == ("198.51.100.1", 67)


@pytest.mark.parametrize("packet, port, words", [
    (dhcp.request(MAC_A, vendor=b"MSFT 5.0"), 67, "not a PXE client"),
    (dhcp.request("11:22:33:44:55:66"), 67, "not a listed machine"),
    (dhcp.request(MAC_A, kind=dhcp.REQUEST), 67, "only a DISCOVER"),
    (dhcp.request(MAC_A, kind=dhcp.DISCOVER), 4011, "only a REQUEST"),
    (dhcp.request(MAC_A, arch_code=6), 67, "architecture"),
    (dhcp.request(MAC_A), 68, "not proxyDHCP's"),
    (b"\x01" * 100, 67, "too short"),
    (dhcp.request(MAC_A)[:236] + b"nope", 67, "cookie"),
    (dhcp.request(MAC_A)[:240] + b"\x35\x09\x01", 67, "longer than the packet"),
])
def test_what_is_never_answered(packet, port, words):
    with pytest.raises(dhcp.Refused, match=words):
        dhcp.answer(packet, port, ("0.0.0.0", 68), config())


def test_answer_any_answers_an_unlisted_pxe_client():
    r = dhcp.answer(dhcp.request("11:22:33:44:55:66", arch_code=7), 67, ("0.0.0.0", 68), config(answer_any=True))
    assert r.boot_file == "x64/ipxe.efi"


def test_a_long_option_split_by_rfc_3396_is_read_whole():
    raw = dhcp._opt(60, b"PXEClient" + b"x" * 300)
    assert raw[1] == 255 and dhcp._options(raw + b"\xff")[60] == b"PXEClient" + b"x" * 300


def test_boot_programs_on_another_machines_tftp_server_are_pointed_to():
    r = dhcp.answer(dhcp.request(MAC_A, arch_code=7), 67, ("0.0.0.0", 68), config(next_server="192.0.2.40"))
    p = dhcp.parse(r.data)
    assert r.data[20:24] == ipaddress.IPv4Address("192.0.2.40").packed and p.options[66] == b"192.0.2.40"
    assert p.options[54] == ipaddress.IPv4Address(SERVER).packed  # the answer is still this proxy's
