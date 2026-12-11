"""What the plugin boots: images, groups (a menu each) and machines (by MAC), kept through the login as one JSON pair
(PXE_MODEL), and read back here into frozen records. Pure: nothing is read or written here but the text given.

- An **image** is a name, a kind, the files it is made of (each its name on the HTTP path, the file under the store
  and its pinned sha256), the architectures it boots on, kernel arguments, and whether it may be offered under
  Secure Boot (only a distro-signed kernel may: kind linux, signed=True).
- A **group** is a menu: images in order, a default, a timeout, and whether its machines boot under Secure Boot.
- A **machine** is a MAC, a name, a group or one image, its own Secure Boot setting (else its group's), and
  "boot once": after one boot it goes back to its local disk until the flag is set again.

Every name is checked: they end up in iPXE and GRUB scripts and on paths, so only [A-Za-z0-9._-] are taken, and a
title is one line of printable text with no quotes."""
from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass, field, replace

from .arch import ARCHES

KINDS = ("linux", "iso", "windows", "chain", "kernel")
# linux: a kernel, initrds and arguments (iPXE `kernel`/`initrd`; GRUB `linux`/`initrd` under Secure Boot)
# iso: one ISO or SAN disk booted by iPXE's `sanboot`: over HTTP (ranges), or an iSCSI target (iscsi:)
# windows: WinPE or Windows setup through wimboot (iPXE `initrd` of each file by its name)
# chain: something chained: an EFI program (memtest86+'s EFI build, another loader), or another server's iPXE script
#   (hand-off to a boot server elsewhere on the LAN)
# kernel: a kernel alone (memtest86+'s BIOS build)
#
# Resources may live on other machines (the user, 2026-12-10: "resources can be on other computers, but plugin
# facilitates network PXE boot for clients on lan"): a file with a `url` is fetched by the client from there, not
# served here, and has no pin (this plugin cannot check another server's bytes; https is preferred where offered).
# The schemes are the ones iPXE fetches or boots from: http, https, tftp, nfs (an iPXE built with NFS) and iscsi
# (sanboot). SMB is not one: iPXE has no SMB, so a Windows share is reached from WinPE itself, after it boots.
SCHEMES = ("http", "https", "tftp", "nfs", "iscsi")
URL = re.compile(r"^(http|https|tftp|nfs)://[A-Za-z0-9.-]+(?::\d{1,5})?(?:/[A-Za-z0-9._~%!+,=:@/-]*)?$"
                 r"|^iscsi:[A-Za-z0-9.-]*:[A-Za-z0-9]*:[0-9]*:[0-9]*:[A-Za-z0-9.:_-]+$")
NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
MAC = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")
SHA256 = re.compile(r"^[0-9a-f]{64}$")
TITLE_BAD = re.compile(r"[\x00-\x1f\x7f\"'`$\\{}]")
ARGS_BAD = re.compile(r"[\x00-\x1f\x7f\"'`$\\;&|<>{}]")
MAX_TIMEOUT_S = 600
LOCAL, SHELL = "local", "shell"  # the two entries every menu ends with: the local disk, iPXE's shell
RESERVED = (LOCAL, SHELL, "_tools", "tftp")


class ModelError(ValueError):
    """What is wrong with a model, in words."""


def mac_of(text: str) -> str:
    """A MAC in one spelling (aa:bb:cc:dd:ee:ff) from any of the usual ones (dashes, dots, none, upper case)."""
    hexes = re.sub(r"[^0-9a-fA-F]", "", str(text or "")).lower()
    if len(hexes) != 12 or re.sub(r"[0-9A-Fa-f:.\- ]", "", str(text)):
        raise ModelError(f"{text!r} is not a MAC address")
    return ":".join(hexes[i:i + 2] for i in range(0, 12, 2))


def _name(what: str, value) -> str:
    if not isinstance(value, str) or not NAME.match(value) or value in RESERVED:
        raise ModelError(f"{what} {value!r}: 1 to 64 of letters, digits, '.', '_' and '-', starting with a letter or "
                         f"digit, and none of {', '.join(RESERVED)}")
    return value


def _title(value, fallback: str) -> str:
    text = str(value or fallback).strip()
    if TITLE_BAD.search(text) or len(text) > 80:
        raise ModelError(f"title {text!r}: one line of at most 80 characters, no quotes, $, braces or backslashes")
    return text


@dataclass(frozen=True)
class File:
    name: str  # its name on the HTTP path and, for windows, the name wimboot is given (BCD, boot.sdi, boot.wim)
    sha256: str = ""  # pinned: a file served here only while its bytes have this hash ("" for a remote one)
    role: str = ""  # linux: kernel | initrd; otherwise ""
    url: str = ""  # on another machine: the client fetches it from there, and nothing is served here

    @property
    def remote(self) -> bool:
        return bool(self.url)


@dataclass(frozen=True)
class Image:
    name: str
    kind: str
    files: tuple[File, ...]
    title: str = ""
    arches: tuple[str, ...] = ("bios", "x64")
    args: str = ""  # kernel arguments (linux, kernel)
    signed: bool = False  # linux: its kernel is signed by a key shim trusts, so it may be offered under Secure Boot

    def file(self, name: str) -> File | None:
        return next((f for f in self.files if f.name == name), None)


@dataclass(frozen=True)
class Group:
    name: str
    images: tuple[str, ...]
    title: str = ""
    default: str = LOCAL
    timeout_s: int = 10
    secure_boot: bool = False


@dataclass(frozen=True)
class Machine:
    mac: str
    name: str = ""
    group: str = ""
    image: str = ""  # one image, no menu (wins over the group)
    secure_boot: bool | None = None  # None: the group's
    once: bool = False  # boot once: after its next boot it goes back to the local disk


@dataclass(frozen=True)
class Model:
    images: tuple[Image, ...] = ()
    groups: tuple[Group, ...] = ()
    machines: tuple[Machine, ...] = ()
    default_group: str = ""  # what an unknown MAC is offered ("" : nothing, its local disk)

    def image(self, name: str) -> Image | None:
        return next((i for i in self.images if i.name == name), None)

    def group(self, name: str) -> Group | None:
        return next((g for g in self.groups if g.name == name), None)

    def machine(self, mac: str) -> Machine | None:
        try:
            mac = mac_of(mac)
        except ModelError:
            return None
        return next((m for m in self.machines if m.mac == mac), None)

    def secure_boot(self, mac: str) -> bool:
        m = self.machine(mac)
        g = self.group((m.group if m else "") or self.default_group)
        if m is not None and m.secure_boot is not None:
            return m.secure_boot
        return bool(g and g.secure_boot)


def _image(d: dict) -> Image:
    name = _name("image", d.get("name"))
    kind = d.get("kind")
    if kind not in KINDS:
        raise ModelError(f"image {name}: kind {kind!r} is none of {', '.join(KINDS)}")
    files = []
    for f in d.get("files") or ():
        fname = f.get("name")
        if not isinstance(fname, str) or not NAME.match(fname):
            raise ModelError(f"image {name}: file name {fname!r} is not a plain file name")
        sha = str(f.get("sha256") or "").lower()
        url = str(f.get("url") or "")
        if url:
            if not URL.match(url):
                raise ModelError(f"image {name}: file {fname}: {url!r} is not an address iPXE boots from "
                                 f"({', '.join(SCHEMES)}; no quotes, spaces or $)")
            if url.startswith("iscsi:") and kind != "iso":
                raise ModelError(f"image {name}: an iSCSI target is booted by sanboot: kind iso")
            if sha and not SHA256.match(sha):
                raise ModelError(f"image {name}: file {fname}: sha256 {sha!r}")
        elif not SHA256.match(sha):
            raise ModelError(f"image {name}: file {fname} has no pinned sha256 (or a url on another machine)")
        role = str(f.get("role") or "")
        if role not in ("", "kernel", "initrd"):
            raise ModelError(f"image {name}: file {fname} role {role!r}")
        files.append(File(fname, sha, role, url))
    if not files:
        raise ModelError(f"image {name}: no files")
    if len({f.name for f in files}) != len(files):
        raise ModelError(f"image {name}: a file named twice")
    if kind == "linux" and [f.role for f in files].count("kernel") != 1:
        raise ModelError(f"image {name}: a linux image has exactly one file of role kernel")
    if kind in ("iso", "chain", "kernel") and len(files) != 1:
        raise ModelError(f"image {name}: a {kind} image is one file")
    arches = tuple(d.get("arches") or ("bios", "x64"))
    if not arches or any(a not in ARCHES for a in arches):
        raise ModelError(f"image {name}: arches {arches!r}, each one of {', '.join(ARCHES)}")
    args = str(d.get("args") or "")
    if ARGS_BAD.search(args) or len(args) > 1024:
        raise ModelError(f"image {name}: kernel arguments with quotes, $, shell or control characters")
    signed = bool(d.get("signed"))
    if signed and kind != "linux":
        raise ModelError(f"image {name}: only a linux image's kernel can be signed for Secure Boot here")
    return Image(name, kind, tuple(files), _title(d.get("title"), name), arches, args, signed)


def parse(text: str | None) -> Model:
    """The model kept as JSON (the login's pair); an empty or missing pair is an empty model. ModelError when wrong."""
    if not text:
        return Model()
    try:
        d = json.loads(text)
    except ValueError as e:
        raise ModelError(f"the kept model is not JSON: {e}") from None
    if not isinstance(d, dict):
        raise ModelError("the kept model is not an object")
    images = tuple(_image(i) for i in d.get("images") or ())
    if len({i.name for i in images}) != len(images):
        raise ModelError("an image named twice")
    names = {i.name for i in images}
    groups = []
    for g in d.get("groups") or ():
        gname = _name("group", g.get("name"))
        imgs = tuple(g.get("images") or ())
        missing = [i for i in imgs if i not in names]
        if missing:
            raise ModelError(f"group {gname}: no image named {', '.join(map(str, missing))}")
        default = str(g.get("default") or LOCAL)
        if default not in (*imgs, LOCAL, SHELL):
            raise ModelError(f"group {gname}: its default {default!r} is not one of its entries")
        timeout = g.get("timeout_s", 10)
        if not isinstance(timeout, int) or isinstance(timeout, bool) or not 0 <= timeout <= MAX_TIMEOUT_S:
            raise ModelError(f"group {gname}: timeout {timeout!r}: 0 to {MAX_TIMEOUT_S} seconds")
        groups.append(Group(gname, imgs, _title(g.get("title"), gname), default, timeout, bool(g.get("secure_boot"))))
    if len({g.name for g in groups}) != len(groups):
        raise ModelError("a group named twice")
    gnames = {g.name for g in groups}
    machines = []
    for m in d.get("machines") or ():
        mac = mac_of(m.get("mac"))
        group, image = str(m.get("group") or ""), str(m.get("image") or "")
        if group and group not in gnames:
            raise ModelError(f"machine {mac}: no group named {group}")
        if image and image not in names:
            raise ModelError(f"machine {mac}: no image named {image}")
        sb = m.get("secure_boot")
        machines.append(Machine(mac, _title(m.get("name"), mac) if m.get("name") else "", group, image,
                                None if sb is None else bool(sb), bool(m.get("once"))))
    if len({m.mac for m in machines}) != len(machines):
        raise ModelError("a machine listed twice")
    default_group = str(d.get("default_group") or "")
    if default_group and default_group not in gnames:
        raise ModelError(f"default group {default_group!r} is not a group")
    return Model(images, tuple(groups), tuple(machines), default_group)


def dump(model: Model) -> str:
    """The model as it is kept (the inverse of parse: parse(dump(m)) == m)."""
    d = {"images": [asdict(i) for i in model.images], "groups": [asdict(g) for g in model.groups],
         "machines": [asdict(m) for m in model.machines], "default_group": model.default_group}
    return json.dumps(d, sort_keys=True, separators=(",", ":"))


def with_machine(model: Model, machine: Machine) -> Model:
    """The model with `machine` added, or put in place of the one of its MAC."""
    kept = tuple(m for m in model.machines if m.mac != machine.mac)
    return parse(dump(replace(model, machines=(*kept, machine))))  # checked as if read back


def without_machine(model: Model, mac: str) -> Model:
    mac = mac_of(mac)
    return replace(model, machines=tuple(m for m in model.machines if m.mac != mac))


def booted_once(model: Model, mac: str) -> Model:
    """After a "boot once" machine was handed its image: its flag cleared, its image and group forgotten, so its next
    boot is its local disk."""
    m = model.machine(mac)
    if m is None or not m.once:
        return model
    return with_machine(model, replace(m, once=False, image="", group=""))
