"""The plugin as the Controller holds it: its settings and model through the login, its /pxe/ path, its fetches, and
its listeners over stand-in sockets (nothing bound, nothing sent on a real network)."""
from __future__ import annotations

import json
import re
import struct
import time

import pytest

import plugin_controller_pxe as module
from liminal_libs import needs
from liminal_libs.sources.conformance import problems
from plugin_controller_pxe import catalog, dhcp, tftp

from conftest import Opener
from helpers import BCD, INITRD, ISO, KERNEL, MAC_A, MAC_B, MAC_C, WIM, model_json, sha

SERVER = "192.0.2.5"


@pytest.fixture
def ready(plugin, login, tmp_path):
    login.save(module.SERVER, SERVER)
    login.save(module.STORE, str(tmp_path))
    plugin.save_model(model_json())
    for img, name, data in (("fedora", "vmlinuz", KERNEL), ("fedora", "initrd.img", INITRD),
                            ("gentoo", "install.iso", ISO), ("winpe", "BCD", BCD), ("winpe", "boot.wim", WIM)):
        (tmp_path / "images" / img).mkdir(parents=True, exist_ok=True)
        (tmp_path / "images" / img / name).write_bytes(data)
    (tmp_path / "tftp" / "x64").mkdir(parents=True)
    (tmp_path / "tftp" / "x64" / "ipxe.efi").write_bytes(b"IPXE" * 100)
    return plugin


# -- the contract -------------------------------------------------------------------------------------------------------
def test_it_meets_the_contract_but_for_the_controller_system_the_library_does_not_know_yet():
    p = module.MACHINE
    assert problems(p) == [f"pxe: SYSTEM 'controller' is none of ['integrator', 'login', 'platform']"]
    assert (p.SYSTEM, p.KIND, p.SECTION, p.api) == ("controller", "machine", "os", "2.2")
    assert p.apis and p.interface()["apis"] == [a.name for a in p.apis]


def test_its_needs_tabs_and_hooks_are_declared():
    p = module.MACHINE
    assert needs.problems(p) == []
    assert all(t.hook in p.HOOKS for t in p.TABS)
    assert set(p.READ_HOOKS) | set(p.PAGE_ONLY_HOOKS) | set(p.SERVICE_HOOKS) == set(p.HOOKS) - set(module.MachinePlugin.HOOKS)
    assert {"start_listeners", "pin_file", "fetch_source"} <= set(p.PAGE_ONLY_HOOKS)


def test_its_icon_is_one_the_library_draws():
    from liminal_libs.ui import STATIC

    drawn = set(re.findall(r"^\s*([a-z]+):\s*'", (STATIC / "icons.js").read_text(encoding="utf-8"), re.M))
    assert module.MACHINE.ICON in drawn


def test_the_version_is_said_the_same_everywhere():
    from pathlib import Path

    root = Path(module.__file__).parents[2]
    assert f'version = "{module.__version__}"' in (root / "pyproject.toml").read_text(encoding="utf-8")
    assert f"## {module.__version__} " in (root / "CHANGELOG.md").read_text(encoding="utf-8")


def test_it_is_for_the_windows_host_alone():
    assert module.PxePlugin(platform="linux").status()["applies"] is False


# -- settings and model -------------------------------------------------------------------------------------------------
def test_nothing_starts_until_the_user_names_the_address_and_the_store(plugin):
    s = plugin.status()
    assert ("set the boot network address (PXE_SERVER_ADDRESS) and the store folder (PXE_STORE), or another machine's "
            "TFTP server (PXE_TFTP_SERVER) first") == s["why"]
    with pytest.raises(PermissionError, match="confirm"):
        plugin.start_listeners()
    with pytest.raises(PermissionError, match="PXE_SERVER_ADDRESS"):
        plugin.start_listeners(confirm=True)


def test_machines_are_kept_through_the_login(plugin, login):
    plugin.save_model(model_json())
    plugin.set_machine("11-22-33-44-55-66", name="new", group="lab", secure_boot="on", once=True)
    kept = json.loads(login.env[module.MODEL])
    assert {"mac": "11:22:33:44:55:66", "name": "new", "group": "lab", "image": "", "secure_boot": True,
            "once": True} in kept["machines"]
    plugin.remove_machine("11:22:33:44:55:66")
    assert plugin.model().machine("11:22:33:44:55:66") is None
    rows = plugin.machines()["tables"][0]["rows"]
    assert [r[0] for r in rows] == [MAC_A, MAC_B, MAC_C]


def test_a_wrong_model_is_never_kept(plugin, login):
    with pytest.raises(Exception):
        plugin.save_model('{"images": [{"name": "../x", "kind": "iso"}]}')
    assert module.MODEL not in login.env


def test_previews_and_dry_runs_send_nothing(ready):
    p = ready.preview(MAC_C)
    assert p["secure_boot"] and "menuentry 'Fedora netinstall'" in p["grub"] and "menu Secure Boot" in p["ipxe"]
    assert ready.dry_run(MAC_C, 7) == {"answered": True, "boot_file": "x64/shimx64.efi", "to": ["255.255.255.255", 68]}
    assert ready.dry_run("11:22:33:44:55:66")["answered"] is False


# -- the /pxe/ path -----------------------------------------------------------------------------------------------------
def test_the_boot_path_serves_scripts_and_pinned_files(ready):
    r = ready.http_get("GET", "/pxe/boot.ipxe")
    assert r["status"] == 200 and "boot.ipxe?mac=${net0/mac}" in r["body"]
    r = ready.http_get("GET", "/pxe/boot.ipxe", f"mac={MAC_A}&platform=efi&buildarch=x86_64")
    assert "menu Lab machines" in r["body"] and f"http://{SERVER}:{module.CONTROLLER_PORT}/pxe/files/fedora/vmlinuz" in r["body"]
    r = ready.http_get("GET", "/pxe/files/fedora/vmlinuz")
    assert r["status"] == 200 and r["length"] == len(KERNEL) and r["path"].endswith("vmlinuz")


def test_an_iso_is_read_by_ranges(ready):
    r = ready.http_get("GET", "/pxe/files/gentoo/install.iso", range_header="bytes=10-19")
    assert (r["status"], r["start"], r["length"]) == (206, 10, 10)
    assert ["Content-Range", f"bytes 10-19/{len(ISO)}"] in r["headers"]
    assert ready.http_get("GET", "/pxe/files/gentoo/install.iso", range_header="bytes=-5")["start"] == len(ISO) - 5
    assert ready.http_get("GET", "/pxe/files/gentoo/install.iso", range_header=f"bytes={len(ISO)}-")["status"] == 416
    assert ready.http_get("GET", "/pxe/files/gentoo/install.iso", range_header="lines=1-2")["status"] == 416


def test_a_changed_file_an_unpinned_one_and_a_path_out_are_not_served(ready, tmp_path):
    (tmp_path / "images" / "fedora" / "vmlinuz").write_bytes(b"tampered")
    assert ready.http_get("GET", "/pxe/files/fedora/vmlinuz")["status"] == 409
    assert ready.http_get("GET", "/pxe/tftp/x64/ipxe.efi")["status"] == 409  # fetched, not pinned
    assert ready.http_get("GET", "/pxe/files/fedora/..%2F..%2Fsecret")["status"] == 404
    assert ready.http_get("GET", "/pxe/tftp/../../secret")["status"] == 403
    assert ready.http_get("GET", "/pxe/files/nope/x")["status"] == 404
    assert ready.http_get("POST", "/pxe/boot.ipxe")["status"] == 405
    assert ready.http_get("GET", "/other")["status"] == 404


def test_grub_configs_are_made_for_tftp_and_http(ready):
    r = ready.http_get("GET", "/pxe/tftp/x64/grub.cfg-01-" + MAC_C.replace(":", "-"))
    assert r["status"] == 200 and "menuentry 'Fedora netinstall'" in r["body"]
    read, close, size = ready._tftp_resolve("x64/grub.cfg")
    assert b"set default=local" in read(0, size)


def test_boot_once_is_spent_by_its_boot(ready):
    r = ready.http_get("GET", "/pxe/boot.ipxe", f"mac={MAC_B}&platform=pcbios&buildarch=i386")
    assert "sanboot --no-describe" in r["body"]
    again = ready.http_get("GET", "/pxe/boot.ipxe", f"mac={MAC_B}&platform=pcbios&buildarch=i386")
    assert "No menu for this machine" in again["body"]
    assert "booted once" in ready.events()["tables"][0]["rows"][0][1]


# -- fetching and pinning -----------------------------------------------------------------------------------------------
DEB = "https://deb.debian.org/debian/dists/bookworm/main/installer-amd64/current/images/"


def test_a_fetch_checked_against_the_makers_sums_is_kept(ready, tmp_path):
    files = {DEB + "netboot/debian-installer/amd64/linux": b"deb-kernel",
             DEB + "netboot/debian-installer/amd64/initrd.gz": b"deb-initrd"}
    sums = "".join(f"{sha(v)}  ./{k[len(DEB):]}\n" for k, v in files.items())
    ready._opener = Opener({**files, DEB + "SHA256SUMS": sums.encode()})
    got = ready.fetch_source("debian-netboot", json.dumps({"suite": "bookworm"}))
    assert [f["checked"] for f in got["files"]] == [True, True]
    assert (tmp_path / "images" / "debian-bookworm" / "linux").read_bytes() == b"deb-kernel"


def test_a_fetch_whose_bytes_are_not_the_published_ones_keeps_nothing(ready, tmp_path):
    url = DEB + "netboot/debian-installer/amd64/linux"
    sums = f"{sha(b'right')}  ./netboot/debian-installer/amd64/linux\n{sha(b'i')}  ./netboot/debian-installer/amd64/initrd.gz\n"
    ready._opener = Opener({url: b"wrong", DEB + "SHA256SUMS": sums.encode()})
    with pytest.raises(catalog.FetchRefused, match="nothing kept"):
        ready.fetch_source("debian-netboot", json.dumps({"suite": "bookworm"}))
    assert not list((tmp_path / "images").glob("debian-*/*"))


def test_unpublished_boot_programs_are_pinned_by_the_users_click(ready, login, tmp_path):
    ready._opener = Opener({catalog.IPXE + "undionly.kpxe": b"U", catalog.IPXE + "x86_64-efi/ipxe.efi": b"E",
                            catalog.IPXE + "arm64-efi/ipxe.efi": b"A"})
    got = ready.fetch_source("ipxe")
    assert [f["checked"] for f in got["files"]] == [False] * 3 and module.PINS not in login.env
    with pytest.raises(PermissionError):
        ready.pin_file("tftp/x64/ipxe.efi", sha(b"E"))
    with pytest.raises(Exception, match="not the one given"):
        ready.pin_file("tftp/x64/ipxe.efi", sha(b"other"), confirm=True)
    ready.pin_file("tftp/x64/ipxe.efi", sha(b"E"), confirm=True)
    assert ready.http_get("GET", "/pxe/tftp/x64/ipxe.efi")["status"] == 200


def test_only_https_is_fetched_and_words_are_plain():
    with pytest.raises(catalog.FetchRefused):
        catalog.fetch("http://example.org/x", "x", None, Opener({}))
    with pytest.raises(catalog.FetchRefused):
        catalog.filled("a/{suite}", {"suite": "../x"})


# -- the listeners (stand-in sockets) -----------------------------------------------------------------------------------
def wait_for(cond, s=2.0):
    end = time.time() + s
    while time.time() < end:
        if cond():
            return True
        time.sleep(0.01)
    return False


def test_listeners_answer_through_their_sockets_and_stop_cleanly(ready, fake_sockets, tmp_path):
    ready.start_listeners(confirm=True)
    try:
        s67, s4011, s69 = fake_sockets.made[:3]
        assert [s.bound for s in (s67, s4011, s69)] == [(SERVER, 67), (SERVER, 4011), (SERVER, 69)]
        s67.inbox.put((dhcp.request(MAC_A, arch_code=7), ("0.0.0.0", 68)))
        assert wait_for(lambda: s67.sent)
        assert s67.sent[0][1] == ("255.255.255.255", 68) and b"x64/ipxe.efi" in s67.sent[0][0]
        s67.inbox.put((dhcp.request("11:22:33:44:55:66"), ("0.0.0.0", 68)))
        assert wait_for(lambda: any("not a listed machine" in w for _, w in ready._service.events))
        assert len(s67.sent) == 1
        # TFTP: an unpinned file is refused, a grub config is sent on a socket of its own
        s69.inbox.put((struct.pack("!H", tftp.RRQ) + b"x64/ipxe.efi\0octet\0", ("192.0.2.9", 2000)))
        assert wait_for(lambda: s69.sent)
        assert s69.sent[0][0][:4] == struct.pack("!HH", tftp.ERROR, tftp.ACCESS)
        s69.inbox.put((struct.pack("!H", tftp.RRQ) + b"x64/grub.cfg\0octet\0", ("192.0.2.9", 2001)))
        assert wait_for(lambda: len(fake_sockets.made) == 4 and fake_sockets.made[3].sent)
        t = fake_sockets.made[3]
        assert t.bound == (SERVER, 0) and t.sent[0][0][:4] == struct.pack("!HH", tftp.DATA, 1)
        t.inbox.put((struct.pack("!HH", tftp.ACK, 1), ("192.0.2.9", 2001)))
        assert wait_for(lambda: any("grub.cfg sent" in w for _, w in ready._service.events))
        with pytest.raises(RuntimeError):
            ready.start_listeners(confirm=True)
    finally:
        assert ready.stop_listeners() == {"stopped": True}
    assert all(s.closed for s in fake_sockets.made) and not ready._service.running


def test_a_port_that_cannot_be_bound_leaves_nothing_open(ready, fake_sockets, monkeypatch):
    def refuse(self, addr):
        if addr[1] == 69:
            raise OSError("in use")
        self.bound = addr
    monkeypatch.setattr(fake_sockets, "bind", refuse)
    with pytest.raises(OSError, match="could not listen"):
        ready.start_listeners(confirm=True)
    assert all(s.closed for s in fake_sockets.made) and not ready._service.running


def test_the_apps_stop_and_a_detach_stop_the_listeners(ready):
    ready.start_listeners(confirm=True)
    ready.app_stopping()
    assert not ready._service.running
    ready.start_listeners(confirm=True)
    ready.detach()
    assert not ready._service.running


# -- getting started, and boot programs on another machine ---------------------------------------------------------------
def states(p):
    return {r[1]: r[2] for r in p.start()["tables"][0]["rows"]}


def test_get_started_walks_from_nothing_to_ready(plugin, login, tmp_path):
    s = plugin.start()
    assert s["summary"] == "next: The boot network"
    assert states(plugin)["Start"] == "to do"
    login.save(module.SERVER, SERVER)
    login.save(module.STORE, str(tmp_path))
    assert plugin.start()["summary"] == "next: iPXE, the boot program"
    for rel, data in (("tftp/bios/undionly.kpxe", b"U"), ("tftp/x64/ipxe.efi", b"E")):
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_bytes(data)
        plugin.pin_file(rel, sha(data), confirm=True)
    plugin.save_model(model_json())
    st = states(plugin)
    assert st["The firewall"] == "yours to check" and st["Which PCs"] == st["What they boot"] == "done"
    assert plugin.start()["summary"] == "next: Start"
    plugin.start_listeners(confirm=True)
    try:
        assert plugin.start()["summary"] == "ready: restart a PC with network boot"
    finally:
        plugin.stop_listeners()


def test_with_tftp_elsewhere_no_store_is_needed_and_69_is_not_bound(plugin, login, fake_sockets):
    login.save(module.SERVER, SERVER)
    login.save(module.TFTP_SERVER, "192.0.2.40")
    plugin.save_model(model_json())
    assert plugin._not_ready() == "" and plugin.firewall_rule()["ports"] == [67, 4011]
    assert states(plugin)["Boot programs on another machine"] == "done"
    assert plugin.dry_run(MAC_A, 7)["boot_file"] == "x64/ipxe.efi"
    plugin.start_listeners(confirm=True)
    try:
        assert [s.bound for s in fake_sockets.made] == [(SERVER, 67), (SERVER, 4011)]
        s67 = fake_sockets.made[0]
        s67.inbox.put((dhcp.request(MAC_A, arch_code=7), ("0.0.0.0", 68)))
        assert wait_for(lambda: s67.sent) and s67.sent[0][0][20:24] == bytes((192, 0, 2, 40))
    finally:
        plugin.stop_listeners()


def test_a_remote_file_is_not_served_here(ready):
    d = json.loads(model_json())
    d["images"].append({"name": "nas", "kind": "chain", "files": [{"name": "m.ipxe", "url": "http://192.0.2.20/m.ipxe"}]})
    ready.save_model(json.dumps(d))
    r = ready.http_get("GET", "/pxe/files/nas/m.ipxe")
    assert r["status"] == 404 and "reads it from http://192.0.2.20/m.ipxe" in r["body"]
    row = next(r for r in ready.images()["tables"][0]["rows"] if r[0] == "nas")
    assert row[5] == "192.0.2.20" and row[6] == "on another machine: not checked here"


def test_a_server_address_that_is_not_ipv4_is_refused(plugin, login, tmp_path):
    login.save(module.SERVER, "boot.lan")
    login.save(module.STORE, str(tmp_path))
    assert "plain IPv4" in plugin._not_ready()
