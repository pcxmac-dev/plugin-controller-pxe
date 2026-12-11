"""What the PXE plugin speaks and serves (plugin API 2.2, liminal_libs.sources.apis): the PXE and DHCP protocols it
answers on the wire, TFTP, iPXE's script language and GRUB's config for the clients, and the makers it fetches boot
programs from. The addresses are the standards' and makers' own documentation pages, each read on `VERIFIED`."""
from __future__ import annotations

from liminal_libs.sources.apis import Api, Area, Call, Link

VERIFIED = "2026-12-10"  # every link below answered 200 that day
RFC = "https://www.rfc-editor.org/rfc/"
IPXE_DOCS = "https://ipxe.org/"
GRUB_MANUAL = "https://www.gnu.org/software/grub/manual/grub/grub.html"

PXE_API = Api(
    name="PXE and proxyDHCP", maker="Intel (PXE 2.1), the IETF (DHCP)", kind="socket",
    about=("The network boot handshake: a client's DHCP DISCOVER with the PXEClient vendor class, answered beside the "
           "network's own DHCP server by a proxyDHCP OFFER that gives no address, only the boot server and file "
           "(UDP 67), and an ACK on UDP 4011. Full DHCP stays with the router or, later, the Controller's DHCP plugin."),
    base="UDP 67 and 4011 on the boot network's address (proxyDHCP)",
    version="PXE 2.1; DHCP RFC 2131/2132; options 93, 94, 97 RFC 4578; long options RFC 3396",
    auth="none (the protocol has none): only listed MACs are answered unless answer any is set",
    limits="one boot network (the address you name)",
    costs="free",
    links=(
        Link("RFC 2131: DHCP", RFC + "rfc2131", "spec"),
        Link("RFC 2132: DHCP options", RFC + "rfc2132", "spec"),
        Link("RFC 4578: DHCP options for PXE", RFC + "rfc4578", "spec"),
        Link("RFC 3396: long DHCP options", RFC + "rfc3396", "spec"),
        Link("iPXE: chainloading and proxyDHCP", IPXE_DOCS + "howto/chainloading", "guide"),
    ),
    areas=(
        Area("DISCOVER/OFFER", "the client's broadcast and the proxy's offer on 67", RFC + "rfc2131",
             covered="answered with the boot file, no address"),
        Area("REQUEST/ACK on 4011", "the boot server's request and answer", RFC + "rfc4578",
             covered="answered to the sender"),
        Area("Option 93", "the client's architecture", RFC + "rfc4578",
             covered="BIOS, UEFI x64, UEFI arm64, UEFI HTTP boot"),
        Area("Options 66/67", "the boot server and file, for a DHCP server that serves them itself", RFC + "rfc2132",
             covered="sent beside the file field; the DHCP plugin's later (D56)"),
    ),
    calls=(
        Call("OFFER", "the boot file for a PXE client", "DISCOVER/OFFER", used="proxyDHCP on 67", writes=True),
        Call("ACK", "the boot file, asked on 4011", "REQUEST/ACK on 4011", used="proxyDHCP on 4011", writes=True),
    ),
    verified=VERIFIED,
)

TFTP_API = Api(
    name="TFTP", maker="the IETF", kind="socket",
    about=("The first stage's transfer: iPXE, or shim and GRUB under Secure Boot, read by the firmware over TFTP "
           "(UDP 69, each transfer on a port of its own). Read-only here: a write is refused."),
    base="UDP 69 on the boot network's address; the store folder's tftp/",
    version="RFC 1350; options RFC 2347, blksize 2348, timeout and tsize 2349, windowsize 7440",
    auth="none (the protocol has none): files outside tftp/ and unpinned files are refused",
    limits=f"block size at most 1468 bytes, window at most 16 blocks, 32 transfers at once",
    costs="free",
    links=(
        Link("RFC 1350: TFTP", RFC + "rfc1350", "reference"),
        Link("RFC 2347: option extension", RFC + "rfc2347", "spec"),
        Link("RFC 2348: blksize", RFC + "rfc2348", "spec"),
        Link("RFC 2349: timeout and tsize", RFC + "rfc2349", "spec"),
        Link("RFC 7440: windowsize", RFC + "rfc7440", "spec"),
    ),
    areas=(
        Area("RRQ", "a read", RFC + "rfc1350", covered="served from tftp/, pinned files only"),
        Area("WRQ", "a write", RFC + "rfc1350", covered="refused"),
        Area("Options", "blksize, tsize, timeout, windowsize", RFC + "rfc2347", covered="all four"),
    ),
    calls=(Call("RRQ", "a boot program", "RRQ", used="the firmware's first stage"),),
    verified=VERIFIED,
)

IPXE_API = Api(
    name="iPXE", maker="the iPXE project (ipxe.org)", kind="file",
    about=("iPXE, the boot program the clients run, and its script language: this plugin makes each machine's "
           "script (its image or its group's menu) and serves it with the images over HTTP under the Controller's "
           "port. iPXE and wimboot are GPL-2: fetched as binaries and run by the clients, never vendored (D21)."),
    base="http://<server>:8780/pxe/boot.ipxe (9780 in the Linux suite)",
    version="iPXE 1.21 and later",
    auth="none: the scripts name only pinned files",
    limits="none",
    costs="free (GPL-2.0)",
    links=(
        Link("iPXE documentation", IPXE_DOCS + "docs", "docs"),
        Link("iPXE scripting", IPXE_DOCS + "scripting", "guide"),
        Link("iPXE commands", IPXE_DOCS + "cmd", "reference"),
        Link("wimboot", IPXE_DOCS + "wimboot", "docs"),
        Link("iPXE downloads", IPXE_DOCS + "download", "tool"),
    ),
    areas=(
        Area("menu/item/choose", "a menu", IPXE_DOCS + "cmd/menu", covered="each group's menu"),
        Area("kernel/initrd/boot", "a kernel and its initrds", IPXE_DOCS + "cmd/kernel", covered="linux images"),
        Area("sanboot", "an ISO over HTTP", IPXE_DOCS + "cmd/sanboot", covered="iso images, by HTTP ranges"),
        Area("chain", "another program", IPXE_DOCS + "cmd/chain", covered="the chain script, efi images"),
        Area("wimboot", "Windows PE and setup", IPXE_DOCS + "wimboot", covered="windows images"),
    ),
    calls=(Call("GET /pxe/boot.ipxe", "a machine's script", "menu/item/choose", used="every iPXE client"),),
    verified=VERIFIED,
)

GRUB_API = Api(
    name="Secure Boot: shim and GRUB", maker="the shim project and the distributions (GNU GRUB)", kind="file",
    about=("Under Secure Boot a client runs the distribution's Microsoft-signed shim, which runs the distribution's "
           "signed GRUB; GRUB reads grub.cfg-01-<mac> or grub.cfg, made here, and boots only signed linux kernels "
           "by HTTP. Both are fetched from the distribution and run by the client, never vendored (D21)."),
    base="tftp/x64/shimx64.efi, grubx64.efi and their configs",
    version="the distribution's (Fedora's on the Images tab)",
    auth="Secure Boot's: Microsoft's UEFI CA signs shim; the distribution's key signs GRUB and its kernels",
    limits="signed linux kernels only: ISOs, wimboot and memtest are left out under Secure Boot",
    costs="free (shim BSD-2-Clause, GRUB GPL-3.0)",
    links=(
        Link("shim", "https://github.com/rhboot/shim", "source"),
        Link("GRUB manual", GRUB_MANUAL, "docs"),
        Link("GRUB: network boot", "https://www.gnu.org/software/grub/manual/grub/html_node/Network.html", "guide"),
    ),
    areas=(
        Area("grub.cfg-01-<mac>", "a machine's config", "https://www.gnu.org/software/grub/manual/grub/html_node/Network.html",
             covered="made from the model"),
        Area("linux/initrd over (http,…)", "a kernel by HTTP", GRUB_MANUAL, covered="signed linux images"),
    ),
    calls=(Call("RRQ grub.cfg-01-<mac>", "a Secure Boot client's menu", "grub.cfg-01-<mac>", used="GRUB"),),
    verified=VERIFIED,
)

APIS = (PXE_API, TFTP_API, IPXE_API, GRUB_API)
