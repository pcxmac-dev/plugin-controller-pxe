"""A model to boot from, shared by the tests."""
from __future__ import annotations

import hashlib
import json

MAC_A = "aa:bb:cc:dd:ee:01"
MAC_B = "aa:bb:cc:dd:ee:02"
MAC_C = "aa:bb:cc:dd:ee:03"


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


KERNEL, INITRD, ISO, BCD, WIM = b"kernel-bytes", b"initrd-bytes", b"iso" * 1000, b"bcd", b"wim" * 10


def model_dict() -> dict:
    return {
        "images": [
            {"name": "fedora", "kind": "linux", "title": "Fedora netinstall", "arches": ["x64"], "signed": True,
             "args": "inst.repo=https://example.invalid/os ip=dhcp",
             "files": [{"name": "vmlinuz", "sha256": sha(KERNEL), "role": "kernel"},
                       {"name": "initrd.img", "sha256": sha(INITRD), "role": "initrd"}]},
            {"name": "gentoo", "kind": "iso", "title": "Gentoo minimal", "arches": ["bios", "x64"],
             "files": [{"name": "install.iso", "sha256": sha(ISO)}]},
            {"name": "winpe", "kind": "windows", "title": "Windows PE", "arches": ["x64"],
             "files": [{"name": "BCD", "sha256": sha(BCD)}, {"name": "boot.wim", "sha256": sha(WIM)}]},
            {"name": "memtest", "kind": "chain", "title": "memtest86+", "arches": ["x64"],
             "files": [{"name": "memtest64.efi", "sha256": sha(b"mt")}]},
        ],
        "groups": [
            {"name": "lab", "title": "Lab machines", "images": ["fedora", "gentoo", "winpe", "memtest"],
             "default": "fedora", "timeout_s": 5},
            {"name": "secure", "title": "Secure Boot", "images": ["fedora", "gentoo"], "secure_boot": True},
        ],
        "machines": [
            {"mac": MAC_A, "name": "bench", "group": "lab"},
            {"mac": MAC_B, "name": "once", "image": "gentoo", "once": True},
            {"mac": MAC_C, "group": "secure"},
        ],
        "default_group": "",
    }


def model_json() -> str:
    return json.dumps(model_dict())
