"""Which boot program a PXE client is given, by what it says it is (pure: no socket, no file).

A client says its firmware and processor in DHCP option 93 (RFC 4578 §2.1; the values are IANA's "Processor
Architecture Types"), and whether it is already iPXE in option 77 (user class "iPXE") or by sending iPXE's own option
175. What it is given:

    BIOS (0)                      bios/undionly.kpxe   (iPXE, over the firmware's UNDI driver)
    UEFI x64 (7, 9)               x64/ipxe.efi         (iPXE)        or x64/shimx64.efi   (Secure Boot: shim, then GRUB)
    UEFI arm64 (11)               arm64/ipxe.efi       (iPXE)        or arm64/shimaa64.efi
    UEFI HTTP boot (16 x64, 19 arm64): the same file, as an http:// address under the Controller's port
    already iPXE (any)            the boot script's http:// address (/pxe/boot.ipxe), which asks for the machine's own

Secure Boot cannot be read from DHCP: it is the machine's or its group's setting (model.Machine.secure_boot)."""
from __future__ import annotations

from dataclasses import dataclass

BIOS, X64, ARM64 = "bios", "x64", "arm64"
ARCHES = (BIOS, X64, ARM64)

# option 93's value -> (our arch, by HTTP boot). 6 (x86 UEFI, 32-bit) and 10 (ARM32 UEFI) are refused: no image here
# is built for them.
CLIENT_ARCH = {0: (BIOS, False), 7: (X64, False), 9: (X64, False), 11: (ARM64, False), 16: (X64, True),
               19: (ARM64, True)}

BOOT_FILES = {  # our arch -> (iPXE, shim, GRUB), each a path under the TFTP root
    BIOS: ("bios/undionly.kpxe", "", ""),
    X64: ("x64/ipxe.efi", "x64/shimx64.efi", "x64/grubx64.efi"),
    ARM64: ("arm64/ipxe.efi", "arm64/shimaa64.efi", "arm64/grubaa64.efi"),
}
SCRIPT_PATH = "boot.ipxe"  # under the HTTP base: the chain script every iPXE is handed


@dataclass(frozen=True)
class Client:
    arch: str  # bios | x64 | arm64
    http: bool  # a UEFI HTTP boot client: it is given an address, not a TFTP name
    ipxe: bool  # already running iPXE


def client_of(options: dict[int, bytes]) -> Client | None:
    """What the client is, from its DHCP options; None for an architecture nothing here boots."""
    raw = options.get(93, b"\x00\x00")
    code = int.from_bytes(raw[:2], "big") if len(raw) >= 2 else 0
    found = CLIENT_ARCH.get(code)
    if found is None:
        return None
    ipxe = options.get(77, b"").rstrip(b"\x00") == b"iPXE" or 175 in options
    return Client(found[0], found[1], ipxe)


def boot_file(client: Client, secure_boot: bool, http_base: str) -> str:
    """The name (TFTP) or address (HTTP boot, iPXE) the client is told to load. `http_base`: http://server:8780/pxe."""
    if client.ipxe:
        return f"{http_base}/{SCRIPT_PATH}"
    ipxe, shim, _grub = BOOT_FILES[client.arch]
    name = shim if (secure_boot and shim) else ipxe
    return f"{http_base}/tftp/{name}" if client.http else name
