# plugin-controller-pxe

PXE network boot for the Liminal Controller (D56, T114): machines on your LAN boot an image or a menu chosen for
their MAC or group, over BIOS, UEFI and UEFI Secure Boot.

- **proxyDHCP** on UDP 67 and 4011, beside your router's DHCP server: it answers PXE clients only, never gives an
  address, and answers only the machines you list unless you set `PXE_ANSWER_ANY=yes`. When the Controller's DHCP
  plugin exists it serves options 66/67 itself and the proxy is switched off.
- **TFTP** on UDP 69, read-only, for the first stage: iPXE (`bios/undionly.kpxe`, `x64/ipxe.efi`, `arm64/ipxe.efi`)
  or, under Secure Boot, the distribution's signed shim and GRUB (`x64/shimx64.efi`, `x64/grubx64.efi`).
- **HTTP** under the Controller's own port (8780; 9780 in the Linux suite) at `/pxe/`: the iPXE scripts, the images'
  files (ISOs by ranges for `sanboot`) and wimboot for Windows PE and setup.
- **Images**: Linux netboot (kernel + initrds), any ISO, Windows PE/setup (wimboot), EFI programs and kernels
  (memtest86+). **Groups** are menus; **machines** are MACs, each a group or one image, with "boot once".

**What it is for** (the user, 2026-12-10): "basically it allows netboot from other pcs and the plugin serves as a way
to get that started", and "resources can be on other computers, but plugin facilitates network PXE boot for clients on
lan". Its **Get started** tab walks the steps in order (the boot network, the boot programs, the firewall, which PCs,
what they boot, start). Files may live on other machines: an image's file can be an `http`, `https`, `tftp`, `nfs` or
`iscsi:` address the client reads from there (SMB is not one: iPXE has none), a `chain` image hands off to another
boot server's iPXE script, and `PXE_TFTP_SERVER` points clients at another machine's TFTP server for the boot
programs (then this plugin binds only UDP 67/4011 and needs no store folder).

Settings (through the login, never a file): `PXE_SERVER_ADDRESS` (this machine's address on the boot network),
`PXE_STORE` (the folder holding `tftp/`, `tools/`, `images/`), `PXE_TFTP_SERVER` (optional), `PXE_ANSWER_ANY`. Kept: `PXE_MODEL`, `PXE_PINS`.

Every file is served only while its bytes have the sha256 pinned for it. Fetches happen on your click, over HTTPS,
checked against the maker's published sums where there are some (Debian), otherwise pinned by your own click after
you read the hash (iPXE, wimboot, Fedora's shim and GRUB). Starting the listeners is a confirmed step: every machine
of the boot network sees them. The Windows firewall needs inbound UDP 67, 69 and 4011 from the local subnet (shown on
the Main tab, added on the firewall plugin's page).

Hosted on the Windows host (D56): sockets bound to the boot network's address receive that interface's broadcasts
there. Linux hosting is not built.

Licence: 0BSD ([LICENSE](LICENSE), [LICENSE.md](LICENSE.md)).
