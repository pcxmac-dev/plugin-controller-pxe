"""Where the boot programs and images come from, and their fetch (on the user's click only, over HTTPS, checked).

Nothing here is vendored (D21): iPXE and wimboot (GPL-2, ipxe.org), shim and GRUB (signed by the distribution; GRUB
GPL-3), memtest86+ (GPL-2) and the distributions' kernels are fetched as files from their makers and run by the
client machine, never by this plugin and never kept in this repository.

A fetch writes <dest>.part, hashes it as it comes, and keeps it only when the hash is the expected one (a vendor's
SHA256SUMS line, read over HTTPS from the same maker); with no published sum (iPXE's builds), the file is kept
unpinned and its hash shown, to be pinned by the user's own click (store.Store.pinned serves nothing unpinned).

Versions are the user's to name (a Fedora release, a Debian suite): no source here picks one. Every address was taken
from the makers' published layouts and answered on `VERIFIED` (Fedora 43-45, Debian bookworm, iPXE's current
layout: its UEFI x64 build is under x86_64-efi/)."""
from __future__ import annotations

import hashlib
import os
import re
from dataclasses import dataclass
from pathlib import Path

VERIFIED = "2026-12-10"  # every address below answered 200 (HEAD) that day
HTTPS = re.compile(r"^https://[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?:/[^\s]*)?$")
CHUNK = 1 << 20
MAX_BYTES = 16 * 2**30  # an ISO's ceiling
MAX_SUMS = 4 * 2**20


@dataclass(frozen=True)
class Source:
    id: str
    title: str
    files: tuple[tuple[str, str, str], ...]  # (store-relative destination, URL template, role)
    sums: str = ""  # a SHA256SUMS URL template whose lines name the files by their path after `sums_base`
    sums_base: str = ""  # the URL prefix the sums' paths are relative to
    needs: tuple[str, ...] = ()  # the words the user fills: {version}, {suite}
    licence: str = ""
    note: str = ""


IPXE = "https://boot.ipxe.org/"
SOURCES = (
    Source("ipxe", "iPXE boot programs (BIOS, UEFI x64, UEFI arm64)",
           (("tftp/bios/undionly.kpxe", IPXE + "undionly.kpxe", ""),
            ("tftp/x64/ipxe.efi", IPXE + "x86_64-efi/ipxe.efi", ""),
            ("tftp/arm64/ipxe.efi", IPXE + "arm64-efi/ipxe.efi", "")),
           licence="GPL-2.0 (fetched and run by the client, never vendored)",
           note="no published checksums: each file is kept unpinned and pinned by your click"),
    Source("wimboot", "wimboot (Windows PE and setup over HTTP)",
           (("tools/wimboot", "https://github.com/ipxe/wimboot/releases/latest/download/wimboot", ""),),
           licence="GPL-2.0 (fetched and run by the client, never vendored)",
           note="no published checksum: pinned by your click"),
    Source("debian-netboot", "Debian installer netboot (amd64)",
           (("images/debian-{suite}/linux",
             "https://deb.debian.org/debian/dists/{suite}/main/installer-amd64/current/images/netboot/debian-installer/amd64/linux",
             "kernel"),
            ("images/debian-{suite}/initrd.gz",
             "https://deb.debian.org/debian/dists/{suite}/main/installer-amd64/current/images/netboot/debian-installer/amd64/initrd.gz",
             "initrd")),
           sums="https://deb.debian.org/debian/dists/{suite}/main/installer-amd64/current/images/SHA256SUMS",
           sums_base="https://deb.debian.org/debian/dists/{suite}/main/installer-amd64/current/images/",
           needs=("suite",), licence="Debian's (DFSG free); the kernel GPL-2, run by the client",
           note="signed by Debian for Secure Boot only through Debian's own shim and GRUB"),
    Source("fedora-pxeboot", "Fedora netinstall kernel and initrd (x86_64)",
           (("images/fedora-{version}/vmlinuz",
             "https://download.fedoraproject.org/pub/fedora/linux/releases/{version}/Everything/x86_64/os/images/pxeboot/vmlinuz",
             "kernel"),
            ("images/fedora-{version}/initrd.img",
             "https://download.fedoraproject.org/pub/fedora/linux/releases/{version}/Everything/x86_64/os/images/pxeboot/initrd.img",
             "initrd")),
           needs=("version",), licence="Fedora's; the kernel GPL-2, run by the client",
           note="its kernel is signed by Fedora's key, which Fedora's shim trusts (Secure Boot)"),
    Source("fedora-shim", "Secure Boot: Fedora's Microsoft-signed shim and signed GRUB (x86_64)",
           (("tftp/x64/shimx64.efi",
             "https://download.fedoraproject.org/pub/fedora/linux/releases/{version}/Everything/x86_64/os/EFI/BOOT/BOOTX64.EFI",
             ""),
            ("tftp/x64/grubx64.efi",
             "https://download.fedoraproject.org/pub/fedora/linux/releases/{version}/Everything/x86_64/os/EFI/BOOT/grubx64.efi",
             "")),
           needs=("version",), licence="shim BSD-2-Clause, GRUB GPL-3.0 (fetched, run by the client, never vendored)",
           note="pinned by your click; GRUB reads grub.cfg-01-<mac> and grub.cfg from x64/, made by this plugin"),
)


class FetchRefused(Exception):
    pass


def source(sid: str) -> Source:
    for s in SOURCES:
        if s.id == sid:
            return s
    raise FetchRefused(f"no source {sid!r}")


def filled(template: str, words: dict[str, str]) -> str:
    for k, v in words.items():
        if not re.fullmatch(r"[A-Za-z0-9._-]{1,32}", str(v)):
            raise FetchRefused(f"{k} {v!r}: letters, digits, '.', '_' and '-' only")
        template = template.replace("{" + k + "}", str(v))
    if "{" in template:
        missing = ", ".join(re.findall(r"{(\w+)}", template))
        raise FetchRefused(f"{template}: a word is missing ({missing})")
    return template


def parse_sums(text: str) -> dict[str, str]:
    """A SHA256SUMS file: path -> sha256 (its "./" prefix and the binary-mode '*' left out)."""
    out = {}
    for line in text.splitlines():
        m = re.match(r"^([0-9a-fA-F]{64})\s+\*?(?:\./)?(\S+)\s*$", line)
        if m:
            out[m.group(2)] = m.group(1).lower()
    return out


def fetch(url: str, dest: Path, expected: str | None, opener, most: int = MAX_BYTES) -> str:
    """`url` saved at `dest`: its sha256. With `expected`, a different hash keeps nothing (FetchRefused). `opener` is
    urllib.request.urlopen's shape (the plugin's; a test's stand-in)."""
    if not HTTPS.match(url):
        raise FetchRefused(f"{url}: only https:// addresses are fetched")
    dest = Path(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    part = dest.with_name(dest.name + ".part")
    h = hashlib.sha256()
    n = 0
    try:
        with opener(url, timeout=60) as r, open(part, "wb") as f:
            while True:
                chunk = r.read(CHUNK)
                if not chunk:
                    break
                n += len(chunk)
                if n > most:
                    raise FetchRefused(f"{url} is larger than {most} bytes")
                h.update(chunk)
                f.write(chunk)
        got = h.hexdigest()
        if expected and got != expected.lower():
            raise FetchRefused(f"{url}: sha256 {got[:12]}… is not the published {expected[:12]}…: nothing kept")
        os.replace(part, dest)
        return got
    finally:
        if part.exists():
            part.unlink()


def fetch_text(url: str, opener, most: int = MAX_SUMS) -> str:
    if not HTTPS.match(url):
        raise FetchRefused(f"{url}: only https:// addresses are fetched")
    with opener(url, timeout=30) as r:
        data = r.read(most + 1)
    if len(data) > most:
        raise FetchRefused(f"{url} is larger than a sums file")
    return data.decode("utf-8", "replace")
