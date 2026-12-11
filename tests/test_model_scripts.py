"""The model (what is kept through the login) and the scripts made from it."""
from __future__ import annotations

import json

import pytest

from plugin_controller_pxe import model as M
from plugin_controller_pxe import scripts

from helpers import MAC_A, MAC_B, MAC_C, model_dict, model_json

BASE = "http://192.0.2.5:8780/pxe"


def test_a_model_reads_back_what_it_kept():
    m = M.parse(model_json())
    assert M.parse(M.dump(m)) == m
    assert [i.name for i in m.images] == ["fedora", "gentoo", "winpe", "memtest"]
    assert m.machine("AA-BB-CC-DD-EE-01").name == "bench" and m.machine("aabb.ccdd.ee01").group == "lab"
    assert M.parse("") == M.Model() and M.parse(None) == M.Model()


@pytest.mark.parametrize("text", ["aa:bb:cc:dd:ee", "zz:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:01:02", "aa;bb;cc;dd;ee;01"])
def test_a_mac_in_any_other_shape_is_refused(text):
    with pytest.raises(M.ModelError):
        M.mac_of(text)


@pytest.mark.parametrize("change, words", [
    (lambda d: d["images"][0].update(name="../etc"), "image"),
    (lambda d: d["images"][0].update(name="local"), "image"),
    (lambda d: d["images"][0].update(title="x\nchain http://evil"), "title"),
    (lambda d: d["images"][0].update(args="quiet; shell"), "arguments"),
    (lambda d: d["images"][0].update(args="a ${x}"), "arguments"),
    (lambda d: d["images"][0]["files"][0].update(sha256="no"), "sha256"),
    (lambda d: d["images"][0]["files"][0].update(name="a/b"), "file name"),
    (lambda d: d["images"][1].update(signed=True), "signed"),
    (lambda d: d["images"][0]["files"][1].update(role="kernel"), "exactly one"),
    (lambda d: d["images"][0].update(arches=["sparc"]), "arches"),
    (lambda d: d["groups"][0]["images"].append("nope"), "no image"),
    (lambda d: d["groups"][0].update(default="nope"), "default"),
    (lambda d: d["groups"][0].update(timeout_s=10_000), "timeout"),
    (lambda d: d["machines"][0].update(group="nope"), "no group"),
    (lambda d: d["machines"].append({"mac": MAC_A.upper()}), "twice"),
    (lambda d: d.update(default_group="nope"), "default group"),
])
def test_what_would_reach_a_script_or_a_path_is_checked(change, words):
    d = model_dict()
    change(d)
    with pytest.raises(M.ModelError, match=words):
        M.parse(json.dumps(d))


def test_boot_once_goes_back_to_the_local_disk_after_one_boot():
    m = M.parse(model_json())
    after = M.booted_once(m, MAC_B)
    assert after.machine(MAC_B) == M.Machine(MAC_B, "once", "", "", None, False)
    assert M.booted_once(after, MAC_B) is after and M.booted_once(m, MAC_A) is m


def test_secure_boot_is_the_machines_else_its_groups():
    m = M.parse(model_json())
    assert m.secure_boot(MAC_C) and not m.secure_boot(MAC_A) and not m.secure_boot("11:22:33:44:55:66")
    m2 = M.with_machine(m, M.Machine(MAC_C, group="secure", secure_boot=False))
    assert not m2.secure_boot(MAC_C)


def test_the_chain_script_asks_again_with_the_machine_and_its_architecture():
    s = scripts.chain_script(BASE)
    assert s.startswith("#!ipxe\n")
    assert f"chain {BASE}/boot.ipxe?mac=${{net0/mac}}&platform=${{platform}}&buildarch=${{buildarch}}" in s


def test_a_menu_offers_only_its_architectures_images_then_the_disk_and_the_shell():
    m = M.parse(model_json())
    efi = scripts.ipxe_script(m, MAC_A, "x64", BASE)
    assert "menu Lab machines" in efi and "choose --default fedora --timeout 5000 target" in efi
    for item in ("item fedora Fedora netinstall", "item gentoo Gentoo minimal", "item winpe Windows PE",
                 "item memtest memtest86+", "item local Local disk", "item shell iPXE shell"):
        assert item in efi
    assert (f"kernel --name vmlinuz {BASE}/files/fedora/vmlinuz initrd=initrd.img inst.repo=https://example.invalid/os "
            "ip=dhcp" in efi)
    assert f"initrd --name initrd.img {BASE}/files/fedora/initrd.img" in efi
    assert f"sanboot --no-describe {BASE}/files/gentoo/install.iso" in efi
    assert f"kernel {BASE}/files/_tools/wimboot\ninitrd {BASE}/files/winpe/BCD BCD\ninitrd {BASE}/files/winpe/boot.wim boot.wim\nboot" in efi
    assert f"chain {BASE}/files/memtest/memtest64.efi" in efi
    assert ":local\nexit\n:shell\nshell" in efi
    bios = scripts.ipxe_script(m, MAC_A, "bios", BASE)
    assert "item gentoo" in bios and "item fedora" not in bios and "item winpe" not in bios
    assert "choose --default local" in bios  # its default is not built for BIOS
    assert "sanboot --no-describe --drive 0x80 || exit" in bios


def test_one_image_is_booted_at_once_and_an_unknown_machine_gets_its_disk():
    m = M.parse(model_json())
    s = scripts.ipxe_script(m, MAC_B, "bios", BASE)
    assert "menu" not in s and f"sanboot --no-describe {BASE}/files/gentoo/install.iso" in s
    unknown = scripts.ipxe_script(m, "11:22:33:44:55:66", "x64", BASE)
    assert "No menu for this machine" in unknown and unknown.rstrip().endswith("exit")
    assert scripts.offers(m, MAC_A, "x64") and not scripts.offers(m, "11:22:33:44:55:66", "x64")
    m2 = M.parse(json.dumps({**model_dict(), "default_group": "lab"}))
    assert "menu Lab machines" in scripts.ipxe_script(m2, "11:22:33:44:55:66", "x64", BASE)
    assert "not one the Controller boots" in scripts.ipxe_script(m, MAC_A, "", BASE)


def test_ipxe_platform_and_buildarch_map_to_ours():
    assert scripts.arch_of("pcbios", "i386") == "bios" and scripts.arch_of("efi", "x86_64") == "x64"
    assert scripts.arch_of("efi", "arm64") == "arm64" and scripts.arch_of("efi", "i386") == ""


def test_grub_under_secure_boot_offers_only_signed_linux_kernels():
    m = M.parse(model_json())
    g = scripts.grub_config(m, MAC_C, "192.0.2.5", 8780)
    assert "menuentry 'Fedora netinstall' --id fedora {" in g
    assert "  linux (http,192.0.2.5:8780)/pxe/files/fedora/vmlinuz inst.repo=https://example.invalid/os ip=dhcp" in g
    assert "  initrd (http,192.0.2.5:8780)/pxe/files/fedora/initrd.img" in g
    assert "# gentoo: left out, its iso boot is not signed for Secure Boot" in g
    assert "set default=local" in g and "menuentry 'Local disk' --id local {\n  exit\n}" in g


# -- resources on other machines (the user, 2026-12-10: "resources can be on other computers") --------------------------
def remote_model() -> M.Model:
    d = model_dict()
    d["images"] += [
        {"name": "nas-fedora", "kind": "linux", "arches": ["x64"], "signed": True,
         "files": [{"name": "vmlinuz", "role": "kernel", "url": "http://192.0.2.20:8080/fedora/vmlinuz"},
                   {"name": "initrd.img", "role": "initrd", "url": "http://192.0.2.20:8080/fedora/initrd.img"}]},
        {"name": "san", "kind": "iso", "arches": ["bios", "x64"],
         "files": [{"name": "disk", "url": "iscsi:192.0.2.30::::iqn.2026-12.lan.nas:boot"}]},
        {"name": "other-pxe", "kind": "chain", "arches": ["bios", "x64"],
         "files": [{"name": "menu.ipxe", "url": "https://boot.example.org/menu.ipxe"}]},
        {"name": "tls-only", "kind": "linux", "arches": ["x64"], "signed": True,
         "files": [{"name": "vmlinuz", "role": "kernel", "url": "https://192.0.2.20/vmlinuz"}]},
    ]
    d["groups"].append({"name": "remote", "images": ["nas-fedora", "san", "other-pxe", "tls-only"]})
    d["machines"].append({"mac": "aa:bb:cc:dd:ee:09", "group": "remote", "secure_boot": True})
    return M.parse(json.dumps(d))


def test_remote_files_are_read_by_the_client_from_their_own_server():
    s = scripts.ipxe_script(remote_model(), "aa:bb:cc:dd:ee:09", "x64", BASE)
    assert "kernel --name vmlinuz http://192.0.2.20:8080/fedora/vmlinuz initrd=initrd.img" in s
    assert "initrd --name initrd.img http://192.0.2.20:8080/fedora/initrd.img" in s
    assert "sanboot --no-describe iscsi:192.0.2.30::::iqn.2026-12.lan.nas:boot" in s
    assert "chain https://boot.example.org/menu.ipxe" in s


def test_grub_reads_remote_http_but_leaves_out_what_it_cannot_reach():
    g = scripts.grub_config(remote_model(), "aa:bb:cc:dd:ee:09", "192.0.2.5", 8780)
    assert "  linux (http,192.0.2.20:8080)/fedora/vmlinuz" in g
    assert "  initrd (http,192.0.2.20:8080)/fedora/initrd.img" in g
    assert "# tls-only: left out, GRUB reads only http:// and tftp://" in g


@pytest.mark.parametrize("url, kind, words", [
    ("smb://nas/share/boot.wim", "windows", "not an address"),
    ("http://nas/a b", "linux", "not an address"),
    ("http://nas/${x}", "linux", "not an address"),
    ("javascript:alert(1)", "chain", "not an address"),
    ("iscsi:192.0.2.30::::iqn.x", "chain", "sanboot"),
])
def test_a_remote_address_iPXE_cannot_boot_from_is_refused(url, kind, words):
    d = model_dict()
    role = "kernel" if kind == "linux" else ""
    d["images"].append({"name": "x", "kind": kind, "files": [{"name": "f", "url": url, "role": role}]})
    with pytest.raises(M.ModelError, match=words):
        M.parse(json.dumps(d))
