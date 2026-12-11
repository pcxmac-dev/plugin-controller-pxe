"""PXE network boot for the Liminal Controller (D56, T114; the user, 2026-12-10: "can i get a PXE plugin for platform ?",
then, of the options asked: the Controller's, proxyDHCP now and full DHCP later, our own servers in Python, on the
Windows host without a container, HTTP under the Controller's 8780 at /pxe/, Linux netboot, any ISO, Windows PE and
tools, Secure Boot by the distribution's shim and GRUB, section OS).

A machine on the boot network powers on and asks for an address; the network's own DHCP server gives it one, and this
plugin's proxyDHCP (UDP 67/4011) tells PXE clients only where their boot program is. The firmware loads iPXE (or, under
Secure Boot, shim and then GRUB) over TFTP (UDP 69), and iPXE asks the Controller's /pxe/ path for the machine's script:
its one image, or its group's menu. Images, groups and machines (by MAC) are kept through the login (PXE_MODEL), as
are the boot programs' pinned hashes (PXE_PINS) and every setting: no settings file.

What it never does on its own: start a listener (a confirmed step on its page, the boot network's address and the
store folder named first: the user defines them, there are no defaults), answer a MAC that is not listed (unless
"answer any" is yes), give an address, fetch anything (each fetch a click, over HTTPS, checked against the maker's
sums when published, else pinned by the user), or serve a file whose bytes are not the ones pinned. iPXE, wimboot,
shim, GRUB, memtest86+ and the kernels are the makers' files, fetched and run by the clients, never vendored (D21).

It is a Controller plugin (SYSTEM "controller"): built now, drawn once the Controller app runs (O22, D45). Until the
library's contract knows that system (liminal_libs.sources.conformance.SYSTEMS), its test says that one shortfall."""
from __future__ import annotations

import json
import sys
import threading
import time
import urllib.request
from pathlib import Path

from liminal_libs.apps.authorization import Unauthorized, pair_name
from liminal_libs.apps.tabs import Tab
from liminal_libs.machines.plugin import MachinePlugin
from liminal_libs.sources.keys import KeyVar

from . import boothttp, catalog, dhcp, scripts, service, tftp
from .apis import APIS
from .model import Machine, Model, ModelError, booted_once, dump, mac_of, parse, with_machine, without_machine
from .store import NotPinned, Store

__version__ = "0.1.0"
LIBS_FLOOR = "1.119.0"

SERVER = "PXE_SERVER_ADDRESS"
STORE = "PXE_STORE"
ANSWER_ANY = "PXE_ANSWER_ANY"
TFTP_SERVER = "PXE_TFTP_SERVER"
MODEL = "PXE_MODEL"  # kept: images, groups, machines (model.dump)
PINS = "PXE_PINS"  # kept: store-relative path -> sha256 of the boot programs and wimboot
YES = "yes"
CONTROLLER_PORT = 9780 if sys.platform.startswith("linux") else 8780  # D45: the Controller's local port
FIREWALL_RULE = {"name": "Liminal PXE (proxyDHCP, TFTP)", "protocol": "udp", "ports": [67, 69, 4011],
                 "remote": "LocalSubnet", "direction": "in"}

KEYS = (
    KeyVar(SERVER, label="Boot network address", secret=False,
           hint="this machine's IPv4 address on the network the clients boot from (the listeners bind to it alone)"),
    KeyVar(STORE, label="Store folder", secret=False,
           hint="the folder that holds tftp/, tools/ and images/ (the boot files); yours to name"),
    KeyVar(TFTP_SERVER, label="TFTP server elsewhere", secret=False,
           hint="optional: another machine's IPv4 address whose TFTP server holds the boot programs; empty: this plugin's"),
    KeyVar(ANSWER_ANY, label="Answer any PXE client", secret=False,
           hint="yes: every PXE client on the boot network is answered; otherwise only the listed machines"),
)


def exactly(value) -> bool:
    """A second confirmation as the page sends it: JSON true and nothing else."""
    return value is True


def _ipv4(text: str) -> bool:
    import ipaddress

    try:
        ipaddress.IPv4Address(str(text))
        return True
    except ValueError:
        return False


def _table(title: str, columns: list[str], rows: list[list], empty: str, note: str = "") -> dict:
    t = {"title": title, "columns": [{"title": c} for c in columns], "rows": rows, "empty": empty}
    if note:
        t["note"] = note
    return t


class PxePlugin(MachinePlugin):
    """proxyDHCP, TFTP and the /pxe/ boot path: network boot by MAC and group, BIOS and UEFI, Secure Boot by shim."""

    name = "pxe"
    title = "PXE network boot"
    about = ("Network boot for the machines of a LAN: proxyDHCP beside your DHCP server, TFTP, iPXE menus and images "
             "per machine or group over the Controller's /pxe/ path, BIOS and UEFI, Secure Boot by shim and GRUB")
    api = "2.2"
    order = 730
    SYSTEM = "controller"
    SECTION = "os"
    ICON = "download"
    keys = KEYS
    apis = APIS
    NEEDS = (
        ("kernel", "windows", "required", "D56: hosted on the Windows host (Linux hosting needs SO_BINDTODEVICE)"),
        ("plugin", "firewall-windows", "part", "UDP 67, 69 and 4011 let in from the boot network"),
        ("internet", "yes", "part", "fetching boot programs and images from their makers, on your click"),
        ("disk", ">= 2 GiB", "part", "the store folder's images (an ISO more)"),
    )
    TABS = (Tab("start", "Get started", "start", 5.0), Tab("machines", "Machines", "machines", 10.0), Tab("menus", "Menus", "menus", 30.0),
            Tab("images", "Images", "images", 30.0), Tab("events", "Events", "events", 5.0))
    HOOKS = (*MachinePlugin.HOOKS, "start", "machines", "menus", "images", "events", "preview", "dry_run", "firewall_rule",
             "set_machine", "remove_machine", "save_model", "fetch_source", "pin_file", "start_listeners",
             "stop_listeners", "http_get")
    READ_HOOKS = ("start", "machines", "menus", "images", "events", "preview", "dry_run", "firewall_rule")
    SERVICE_HOOKS = ("http_get",)  # the Controller's /pxe/ route asks it
    PAGE_ONLY_HOOKS = ("set_machine", "remove_machine", "save_model", "fetch_source", "pin_file", "start_listeners",
                       "stop_listeners")
    KEEPS = ((MODEL, "the images, groups (menus) and machines (MACs)"),
             (PINS, "the boot programs' and wimboot's pinned sha256"))
    INTERNAL_NOTES = (
        "proxyDHCP never gives an address: the network's DHCP server keeps that, and later the Controller's DHCP "
        "plugin serves options 66/67 itself, when this plugin's proxy is switched off (D56).",
        "Listeners bind to the boot network's address alone, on Windows (where that receives the interface's "
        "broadcasts); each TFTP transfer uses an ephemeral port, as RFC 1350 asks.",
        "The firewall rule (UDP 67, 69, 4011 from the boot network) is shown on the Main tab and added on the Windows "
        "firewall's page: no firewall hook takes another plugin's rule yet.",
    )

    def __init__(self, socket_factory=None, opener=None, clock=time.time, platform: str | None = None):
        self._platform = platform or sys.platform
        self._service = service.Service(socket_factory, clock)
        self._opener = opener or urllib.request.urlopen
        self._clock = clock
        self._lock = threading.Lock()

    # -- what it keeps (through the login) -----------------------------------------------------------------------------
    def setting(self, variable: str) -> str:
        try:
            return str(self.held_login().vector(pair_name(variable)) or "").strip()
        except Unauthorized:
            return ""

    def _save(self, variable: str, value: str | None) -> None:
        self.held_login().save(variable, value)

    def model(self) -> Model:
        return parse(self.setting(MODEL))

    def pins(self) -> dict:
        try:
            got = json.loads(self.setting(PINS) or "{}")
        except ValueError:
            return {}
        return got if isinstance(got, dict) else {}

    def store(self) -> Store | None:
        root = self.setting(STORE)
        return Store(Path(root).expanduser()) if root else None

    def context(self) -> boothttp.Context:
        return boothttp.Context(self.model(), self.store(), self.pins(), self.setting(SERVER), CONTROLLER_PORT)

    def _not_ready(self) -> str:
        why = []
        if not self.setting(SERVER):
            why.append(f"the boot network address ({SERVER})")
        elif not _ipv4(self.setting(SERVER)):
            why.append(f"a plain IPv4 address in {SERVER}")
        if self.setting(TFTP_SERVER) and not _ipv4(self.setting(TFTP_SERVER)):
            why.append(f"a plain IPv4 address in {TFTP_SERVER}")
        if not self.setting(STORE) and not self.setting(TFTP_SERVER):
            why.append(f"the store folder ({STORE}), or another machine's TFTP server ({TFTP_SERVER})")
        return ("set " + " and ".join(why) + " first") if why else ""

    def own_tftp(self) -> bool:
        return not self.setting(TFTP_SERVER)

    # -- the machine hooks -----------------------------------------------------------------------------------------------
    def not_for_here(self) -> str:
        return "" if self._platform == "win32" else "D56 hosts PXE on the Windows host; Linux hosting is not built"

    def present(self) -> bool:
        return True  # nothing to install: its servers are its own Python

    def status(self) -> dict:
        note = self.not_for_here()
        if note:
            return self.not_here_status(note)
        try:
            m = self.model()
            bad = ""
        except ModelError as e:
            m, bad = Model(), f"the kept model is wrong: {e}"
        svc = self._service
        facts = [["Boot network", self.setting(SERVER) or "not set"],
                 ["Store folder", self.setting(STORE) or "not set"],
                 ["Answers", "every PXE client" if self.setting(ANSWER_ANY) == YES else "listed machines only"],
                 ["Listening", f"yes, on {svc.address}: UDP 67, 4011, 69" if svc.running else "no"],
                 ["Boot path", f"http://{self.setting(SERVER) or '<address>'}:{CONTROLLER_PORT}/pxe/"],
                 ["TFTP", f"another machine's, {self.setting(TFTP_SERVER)}" if not self.own_tftp() else "this plugin's"],
                 ["Firewall rule", "inbound UDP " + ", ".join(map(str, self.firewall_rule()["ports"]))
                  + " from LocalSubnet"]]
        summary = (f"{len(m.machines)} machine{'s' if len(m.machines) != 1 else ''}, {len(m.groups)} menu"
                   f"{'s' if len(m.groups) != 1 else ''}, {len(m.images)} image{'s' if len(m.images) != 1 else ''}; "
                   + ("listening" if svc.running else "not listening"))
        return {"present": True, "valid": not bad, "summary": summary + (f"; {bad}" if bad else ""),
                "tables": [_table("PXE", ["What", "Value"], facts, "")],
                "actions": [{"hook": "start_listeners", "title": "Start listening", "confirm": True,
                             "disabled": svc.running or bool(self._not_ready())},
                            {"hook": "stop_listeners", "title": "Stop", "disabled": not svc.running}],
                "why": self._not_ready()}

    def setup(self, log=None, steps=None) -> list[dict]:
        return [{"step": "settings", "ok": not self._not_ready(), "detail": self._not_ready() or "set"},
                {"step": "firewall", "ok": True, "detail": "add the rule on the Windows firewall's page: "
                                                          + json.dumps(FIREWALL_RULE)}]

    # -- the tabs (reads) ------------------------------------------------------------------------------------------------
    def start(self) -> dict:
        """Get started (the user, 2026-12-10: "basically it allows netboot from other pcs and the plugin serves as a way
        to get that started"): each step to network-boot a PC of the LAN from here, its state read now, and what to do
        next, in order. Nothing here changes anything."""
        m, st, pins, own = self.model(), self.store(), self.pins(), self.own_tftp()
        server = self.setting(SERVER)
        steps = []

        def step(title, done, todo, action=None):
            steps.append([len(steps) + 1, title, "done" if done else "to do", "–" if done else todo, action or "–"])

        step("The boot network", bool(server) and _ipv4(server),
             f"set {SERVER} to this machine's address on the LAN the PCs boot from")
        if own:
            step("Where the boot files are kept", bool(st), f"set {STORE} (or {TFTP_SERVER}: a TFTP server elsewhere)")
            ipxe = [r for r in ("tftp/bios/undionly.kpxe", "tftp/x64/ipxe.efi") if r in pins]
            step("iPXE, the boot program", len(ipxe) == 2,
                 "fetch iPXE on the Images tab, read the hashes, pin both files",
                 {"form": "fetch-source", "title": "Fetch iPXE", "values": {"source": "ipxe"}})
        else:
            step("Boot programs on another machine", True, "")
        rule = self.firewall_rule()
        step("The firewall", False,
             f"on the Windows firewall's page: inbound UDP {', '.join(map(str, rule['ports']))} from {rule['remote']}")
        steps[-1][2] = "yours to check"  # no firewall hook reads or takes another plugin's rule yet
        step("Which PCs", bool(m.machines) or self.setting(ANSWER_ANY) == YES,
             f"list a PC's MAC on the Machines tab (or set {ANSWER_ANY}=yes)")
        boots = any(scripts.offers(m, x.mac, a) for x in m.machines for a in ("bios", "x64", "arm64")) or bool(m.default_group)
        step("What they boot", boots, "add an image (here or on another machine's server), a menu, and give a PC one")
        running = self._service.running
        step("Start", running, "start proxyDHCP" + (" and TFTP" if own else "") + " (confirmed: every PC on the LAN sees it)",
             None if running or self._not_ready() else {"hook": "start_listeners", "title": "Start", "confirm": True})
        step("Boot a PC", False, "set the PC's firmware to network (PXE) boot first, then restart it; the Events tab shows it")
        steps[-1][2] = "on the PC"
        nxt = next((s for s in steps if s[2] == "to do"), None)
        return {"summary": f"next: {nxt[1]}" if nxt else "ready: restart a PC with network boot",
                "tables": [_table("Get started", ["#", "Step", "State", "What to do", ""], steps, "")]}

    def machines(self) -> dict:
        m = self.model()
        rows = [[x.mac, x.name or "–", x.image or x.group or (f"{m.default_group} (default)" if m.default_group
                                                               else "local disk"),
                 "group's" if x.secure_boot is None else ("on" if x.secure_boot else "off"),
                 "yes" if x.once else "–"] for x in m.machines]
        return {"tables": [_table("Machines", ["MAC", "Name", "Boots", "Secure Boot", "Boot once"], rows,
                                  "No machine is listed: only listed MACs are answered unless answer any is yes.")]}

    def menus(self) -> dict:
        m = self.model()
        rows = [[g.name, g.title, ", ".join(g.images) or "–", g.default, f"{g.timeout_s} s",
                 "on" if g.secure_boot else "off"] for g in m.groups]
        return {"tables": [_table("Menus (groups)", ["Group", "Title", "Images", "Default", "Timeout", "Secure Boot"],
                                  rows, "No menu yet.",
                                  note=f"an unknown MAC gets: {m.default_group or 'its local disk'}")]}

    def images(self) -> dict:
        m, st, pins = self.model(), self.store(), self.pins()
        rows = []
        for i in m.images:
            ok = "–"
            remote = sorted({f.url.split("/")[2] if "://" in f.url else f.url.split(":")[1] for f in i.files if f.remote})
            if all(f.remote for f in i.files):
                ok = "on another machine: not checked here"
            elif st is not None:
                ok = "ok"
                for f in (f for f in i.files if not f.remote):
                    try:
                        st.pinned(f"images/{i.name}/{f.name}", f.sha256)
                    except (NotPinned, tftp.TftpRefused) as e:
                        ok = str(e)
                        break
            rows.append([i.name, i.kind, ", ".join(i.arches), "yes" if i.signed else "–", len(i.files),
                         ", ".join(["here"] * any(not f.remote for f in i.files) + remote), ok])
        boot = []
        for s in catalog.SOURCES:
            for rel, _url, _role in s.files:
                if rel.startswith(("tftp/", "tools/")):
                    state = "–"
                    if st is not None:
                        state = "pinned" if rel in pins else ("fetched, not pinned" if st.exists(rel) else "missing")
                    boot.append([rel, s.title, state, s.licence])
        sources = [[s.id, s.title, ", ".join(s.needs) or "–", s.note] for s in catalog.SOURCES]
        return {"tables": [_table("Images", ["Image", "Kind", "Architectures", "Signed", "Files", "Where", "Files check"], rows,
                                  "No image yet."),
                           _table("Boot programs", ["File", "From", "State", "Licence"], boot, ""),
                           _table("Sources", ["Source", "What", "You name", "Note"], sources, "")]}

    def events(self) -> dict:
        rows = [[time.strftime("%H:%M:%S", time.localtime(t)), w] for t, w in reversed(self._service.events)]
        return {"tables": [_table("Events", ["When", "What"], rows, "Nothing yet.")]}

    def preview(self, mac: str, arch: str = "x64") -> dict:
        """The scripts a machine would be handed (iPXE, and GRUB's under Secure Boot), made now; nothing served."""
        ctx = self.context()
        mac = mac_of(mac)
        return {"mac": mac, "ipxe": scripts.ipxe_script(ctx.model, mac, arch, ctx.base),
                "grub": scripts.grub_config(ctx.model, mac, ctx.server or "<address>", CONTROLLER_PORT),
                "secure_boot": ctx.model.secure_boot(mac)}

    def dry_run(self, mac: str, arch_code: int = 7, ipxe: bool = False) -> dict:
        """What proxyDHCP would answer a client like this, made from a packet built here; nothing sent."""
        try:
            reply = dhcp.answer(dhcp.request(mac_of(mac), arch_code=int(arch_code),
                                             user_class=b"iPXE" if ipxe else b""),
                                dhcp.SERVER_PORT, ("0.0.0.0", 68), self._dhcp_config())
        except dhcp.Refused as e:
            return {"answered": False, "why": str(e)}
        return {"answered": True, "boot_file": reply.boot_file, "to": list(reply.to)}

    def firewall_rule(self) -> dict:
        rule = dict(FIREWALL_RULE)
        if not self.own_tftp():
            rule["ports"] = [67, 4011]
            rule["name"] = "Liminal PXE (proxyDHCP)"
        return rule

    # -- changes (the page's) --------------------------------------------------------------------------------------------
    def set_machine(self, mac, name="", group="", image="", secure_boot="", once=False) -> dict:
        sb = {"": None, "on": True, "off": False, True: True, False: False, None: None}.get(secure_boot, "bad")
        if sb == "bad":
            raise ModelError("secure boot: on, off, or empty for the group's")
        with self._lock:
            m = with_machine(self.model(), Machine(mac_of(mac), str(name or ""), str(group or ""), str(image or ""),
                                                   sb, bool(once)))
            self._save(MODEL, dump(m))
        return {"saved": mac_of(mac)}

    def remove_machine(self, mac) -> dict:
        with self._lock:
            self._save(MODEL, dump(without_machine(self.model(), mac)))
        return {"removed": mac_of(mac)}

    def save_model(self, text: str) -> dict:
        """The whole model, as JSON (the Menus and Images tabs' editor): checked before it is kept."""
        m = parse(text)
        with self._lock:
            self._save(MODEL, dump(m))
        return {"images": len(m.images), "groups": len(m.groups), "machines": len(m.machines)}

    def fetch_source(self, source: str, words: str = "{}") -> dict:
        """One source's files fetched into the store (a click on the Images tab): each checked against its maker's
        published sums when there are some (and pinned then), else kept unpinned with its hash shown."""
        st = self.store()
        if st is None:
            raise catalog.FetchRefused(f"set the store folder ({STORE}) first")
        s = catalog.source(source)
        given = json.loads(words or "{}")
        if not isinstance(given, dict) or set(given) != set(s.needs):
            raise catalog.FetchRefused(f"{s.id} needs {', '.join(s.needs) or 'nothing'}")
        sums = {}
        if s.sums:
            sums = catalog.parse_sums(catalog.fetch_text(catalog.filled(s.sums, given), self._opener))
        base = catalog.filled(s.sums_base, given) if s.sums_base else ""
        out = []
        for rel_t, url_t, role in s.files:
            rel, url = catalog.filled(rel_t, given), catalog.filled(url_t, given)
            expected = sums.get(url[len(base):]) if base and url.startswith(base) else None
            if s.sums and not expected:
                raise catalog.FetchRefused(f"{url} is not in its maker's sums: nothing fetched")
            got = catalog.fetch(url, st.root / rel, expected, self._opener)
            out.append({"file": rel, "sha256": got, "role": role, "checked": bool(expected)})
        if any(o["checked"] for o in out):
            with self._lock:
                pins = self.pins()
                for o in out:
                    if o["checked"] and o["file"].startswith(("tftp/", "tools/")):
                        pins[o["file"]] = o["sha256"]
                self._save(PINS, json.dumps(pins, sort_keys=True))
        return {"source": s.id, "files": out}

    def pin_file(self, rel: str, sha256: str, confirm=False) -> dict:
        """A boot program or wimboot pinned by the user, after reading its hash on the Images tab: the file on disk must
        have that hash now. A second confirmation (confirm true): a pinned file is served to every client."""
        if not exactly(confirm):
            raise PermissionError("pinning serves this file to every boot client: confirm it")
        if not str(rel).startswith(("tftp/", "tools/")):
            raise ValueError("only tftp/ and tools/ files are pinned here; an image's files by the model")
        st = self.store()
        if st is None:
            raise catalog.FetchRefused(f"set the store folder ({STORE}) first")
        got = st.sha256(st.path(rel))
        if got != str(sha256).lower():
            raise NotPinned(f"{rel}'s sha256 is {got}, not the one given")
        with self._lock:
            pins = self.pins()
            pins[rel] = got
            self._save(PINS, json.dumps(pins, sort_keys=True))
        return {"pinned": rel, "sha256": got}

    # -- the listeners ---------------------------------------------------------------------------------------------------
    def _dhcp_config(self) -> dhcp.Config:
        m = self.model()
        server = self.setting(SERVER) or "0.0.0.0"
        return dhcp.Config(server, f"http://{server}:{CONTROLLER_PORT}{boothttp.PREFIX}",
                           frozenset(x.mac for x in m.machines), self.setting(ANSWER_ANY) == YES, m.secure_boot,
                           self.setting(TFTP_SERVER))

    def _tftp_resolve(self, rel: str):
        ctx = self.context()
        made = boothttp.virtual(ctx, rel)
        if made is not None:
            read, close = tftp.bytes_reader(made)
            return read, close, len(made)
        if ctx.store is None:
            raise tftp.TftpRefused(tftp.NOT_FOUND, "no store folder")
        try:
            path = ctx.store.pinned(f"tftp/{rel}", ctx.pins.get(f"tftp/{rel}"))
        except NotPinned as e:
            raise tftp.TftpRefused(tftp.ACCESS, str(e)) from None
        size = tftp.size_of(path)
        read, close = tftp.file_reader(path)
        return read, close, size

    def start_listeners(self, confirm=False) -> dict:
        """proxyDHCP and TFTP started on the boot network's address: a confirmed step (confirm true), since every
        machine of that network sees them."""
        if not exactly(confirm):
            raise PermissionError("every machine on the boot network sees proxyDHCP and TFTP: confirm the start")
        note = self.not_for_here() or self._not_ready()
        if note:
            raise PermissionError(note)
        self.model()  # a wrong model refuses the start (ModelError)
        self._service.start(self.setting(SERVER), self._dhcp_config, self._tftp_resolve if self.own_tftp() else None)
        return {"listening": self._service.address}

    def stop_listeners(self) -> dict:
        return {"stopped": self._service.stop()}

    def app_stopping(self) -> None:
        self._service.stop()

    def detach(self) -> None:
        self._service.stop()  # resident only while a client (the Controller) holds it
        super().detach()

    # -- the Controller's /pxe/ route ------------------------------------------------------------------------------------
    def _served(self, mac: str) -> None:
        with self._lock:
            m = self.model()
            after = booted_once(m, mac)
            if after is not m:
                self._save(MODEL, dump(after))
                self._service.note(f"{mac} booted once: back to its local disk")

    def http_get(self, method: str, path: str, query: str = "", range_header: str | None = None) -> dict:
        """One request of the Controller's /pxe/ path: the answer as {status, type, headers, body | path, start,
        length}; the Controller writes it (a file from `path`)."""
        r = boothttp.handle(self.context(), method, path, query, range_header, served=self._served)
        out = {"status": r.status, "type": r.type, "headers": [list(h) for h in r.headers]}
        if r.path is not None:
            out.update(path=str(r.path), start=r.start, length=r.length)
        else:
            out["body"] = r.body.decode("utf-8", "replace")
        return out


MACHINE = PxePlugin()
