"""The boot scripts the clients are handed, made from the model (pure: text in, text out).

- iPXE: the chain script every iPXE gets first (`chain_script`: it asks again with its MAC, architecture and
  platform), then the machine's own (`ipxe_script`): one image booted at once, or its group's menu, filtered to the
  images built for its architecture, ending with the local disk and iPXE's shell.
- GRUB (Secure Boot): shim loads the distro's signed GRUB, which reads grub.cfg-01-<mac-with-dashes> then grub.cfg
  from its folder over TFTP (both answered here: `grub_config`). Only linux images marked signed are offered, by
  (http,server:port) paths; anything else is left out with a comment saying why.

Names and titles were checked by the model (model.NAME, TITLE_BAD), so nothing here quotes or escapes."""
from __future__ import annotations

import re

from .arch import ARM64, BIOS, X64
from .model import LOCAL, SHELL, Image, Model

PLATFORM_ARCH = {("pcbios", "i386"): BIOS, ("pcbios", "x86_64"): BIOS, ("efi", "x86_64"): X64, ("efi", "arm64"): ARM64}


def arch_of(platform: str, buildarch: str) -> str:
    """Our arch from iPXE's ${platform} and ${buildarch}; "" when it is none of ours."""
    return PLATFORM_ARCH.get((str(platform or ""), str(buildarch or "")), "")


def chain_script(http_base: str) -> str:
    return ("#!ipxe\n"
            "# Liminal PXE: ask again, saying which machine this is\n"
            f"chain {http_base}/boot.ipxe?mac=${{net0/mac}}&platform=${{platform}}&buildarch=${{buildarch}} || "
            "goto failed\n"
            ":failed\n"
            "echo The Liminal Controller did not answer: booting the local disk\n"
            "exit\n")


def _local(arch: str) -> list[str]:
    # BIOS: `sanboot --no-describe --drive 0x80` boots the first disk; UEFI: `exit` hands back to the firmware's order
    return ["sanboot --no-describe --drive 0x80 || exit"] if arch == BIOS else ["exit"]


def where(image: Image, f, base: str) -> str:
    """Where the client reads a file: its own address on another machine, else this Controller's /pxe/files/."""
    return f.url or f"{base}/files/{image.name}/{f.name}"


def _boot(image: Image, base: str, arch: str) -> list[str]:
    if image.kind == "linux":
        kernel = next(f for f in image.files if f.role == "kernel")
        initrds = [f for f in image.files if f.role != "kernel"]
        args = " ".join(x for x in (" ".join(f"initrd={f.name}" for f in initrds) if arch != BIOS else "",
                                    image.args) if x)
        lines = [f"kernel --name {kernel.name} {where(image, kernel, base)}" + (f" {args}" if args else "")]
        lines += [f"initrd --name {f.name} {where(image, f, base)}" for f in initrds]
        return [*lines, "boot"]
    one = image.files[0]
    if image.kind == "iso":
        return [f"sanboot --no-describe {where(image, one, base)}"]
    if image.kind == "windows":
        return [f"kernel {base}/files/_tools/wimboot",
                *(f"initrd {where(image, f, base)} {f.name}" for f in image.files), "boot"]
    if image.kind == "chain":
        return [f"chain {where(image, one, base)}"]
    return [f"kernel {where(image, one, base)}" + (f" {image.args}" if image.args else ""), "boot"]  # kernel


def _offered(model: Model, names, arch: str) -> list[Image]:
    out = []
    for n in names:
        img = model.image(n)
        if img is not None and arch in img.arches:
            out.append(img)
    return out


def offers(model: Model, mac: str, arch: str) -> bool:
    """Whether the machine's script hands it a boot (its image, or a menu), rather than its local disk."""
    if not arch:
        return False
    m = model.machine(mac)
    if m is not None and m.image:
        img = model.image(m.image)
        return img is not None and arch in img.arches
    return model.group((m.group if m else "") or model.default_group) is not None


def ipxe_script(model: Model, mac: str, arch: str, http_base: str) -> str:
    """The script for the machine with this MAC on this arch: its one image, its group's menu (the default group's
    for an unknown MAC), or its local disk."""
    head = ["#!ipxe", f"# Liminal PXE for {mac} ({arch or 'unknown architecture'})"]
    m = model.machine(mac)
    if not arch:
        return "\n".join([*head, "echo This architecture is not one the Controller boots", "exit"]) + "\n"
    if m is not None and m.image:
        img = model.image(m.image)
        if img is not None and arch in img.arches:
            return "\n".join([*head, f"echo Booting {img.title}", *_boot(img, http_base, arch)]) + "\n"
        return "\n".join([*head, f"echo {m.image} is not built for {arch}: booting the local disk", *_local(arch)]) + "\n"
    group = model.group((m.group if m else "") or model.default_group)
    if group is None:
        return "\n".join([*head, "echo No menu for this machine: booting the local disk", *_local(arch)]) + "\n"
    images = _offered(model, group.images, arch)
    default = group.default if group.default in (LOCAL, SHELL, *(i.name for i in images)) else LOCAL
    lines = [*head, f"menu {group.title}"]
    lines += [f"item {i.name} {i.title}" for i in images]
    lines += [f"item {LOCAL} Local disk", f"item {SHELL} iPXE shell"]
    timeout = f" --timeout {group.timeout_s * 1000}" if group.timeout_s else ""
    lines += [f"choose --default {default}{timeout} target && goto ${{target}} || goto {LOCAL}"]
    for i in images:
        lines += [f":{i.name}", *_boot(i, http_base, arch)]
    lines += [f":{LOCAL}", *_local(arch), f":{SHELL}", "shell"]
    return "\n".join(lines) + "\n"


def _grub_path(url: str) -> str:
    """GRUB's spelling of a remote file, (http,host:port)/path or (tftp,host)/path; "" for what GRUB cannot read
    (https, nfs, iscsi)."""
    m = re.match(r"^(http|tftp)://([A-Za-z0-9.-]+(?::\d+)?)(/.*)?$", url)
    return f"({m.group(1)},{m.group(2)}){m.group(3) or '/'}" if m else ""


def grub_config(model: Model, mac: str, server: str, port: int) -> str:
    """GRUB's config for a Secure Boot client: its signed linux images by HTTP, then the local disk (exit to the
    firmware). `mac` "" for the plain grub.cfg (an unknown machine: the default group)."""
    m = model.machine(mac) if mac else None
    names: tuple[str, ...] = ()
    title = "Liminal PXE"
    default = LOCAL
    timeout = 10
    if m is not None and m.image:
        names, timeout = (m.image,), 0
        default = m.image
    else:
        g = model.group((m.group if m else "") or model.default_group)
        if g is not None:
            names, title, default, timeout = g.images, g.title, g.default, g.timeout_s
    lines = [f"# {title} (Secure Boot: only signed linux kernels are offered)", f"set timeout={timeout}"]
    entries = []
    for n in names:
        img = model.image(n)
        if img is None:
            continue
        if img.kind != "linux" or not img.signed:
            lines.append(f"# {img.name}: left out, its {img.kind} boot is not signed for Secure Boot")
            continue
        paths = {f.name: _grub_path(f.url) if f.url else f"(http,{server}:{port})/pxe/files/{img.name}/{f.name}"
                 for f in img.files}
        if not all(paths.values()):
            lines.append(f"# {img.name}: left out, GRUB reads only http:// and tftp:// addresses, not its files' ones")
            continue
        kernel = next(f for f in img.files if f.role == "kernel")
        initrds = " ".join(paths[f.name] for f in img.files if f.role != "kernel")
        entries.append((img.name, [f"menuentry '{img.title}' --id {img.name} {{",
                                   f"  linux {paths[kernel.name]}" + (f" {img.args}" if img.args else ""),
                                   *([f"  initrd {initrds}"] if initrds else []), "}"]))
    ids = [e[0] for e in entries]
    lines.append(f"set default={default if default in ids else LOCAL}")
    for _, body in entries:
        lines += body
    lines += [f"menuentry 'Local disk' --id {LOCAL} {{", "  exit", "}"]
    return "\n".join(lines) + "\n"
