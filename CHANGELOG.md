# Changelog

## 0.1.0 (2026-12-10, unreleased: no repository yet)

The first build (D56, T114): proxyDHCP (UDP 67/4011, PXE clients only, no addresses), read-only TFTP (UDP 69,
blksize/tsize/timeout/windowsize), the Controller's /pxe/ boot path (iPXE chain and machine scripts, pinned files,
HTTP ranges for ISOs, GRUB configs for Secure Boot), images, groups and machines kept through the login, fetches from
the makers on a click, listeners started only by a confirmed step. A Get started tab; resources on other machines
(remote http/https/tftp/nfs/iscsi files, chain to another boot server, PXE_TFTP_SERVER). Unit tests with stand-in sockets, login and opener.
