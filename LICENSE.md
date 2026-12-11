# Licence requirements: plugin-controller-pxe

## This repository's code

Everything in this repository is Liminal's own code, released under the BSD Zero Clause License (0BSD, SPDX `0BSD`).
The full text is in [LICENSE](LICENSE). Use it for anything, with or without credit; there is no warranty. The
copyright holder (the Liminal authors, pcxmac-dev) may release future versions under a stricter licence; every
version already released stays 0BSD. Outside contributions are accepted only under 0BSD on those terms.

## Third-party parts in this repository

None.

## Dependencies (installed, not included)

- **liminal-libs** (`liminal-libs>=1.119.0`): Liminal's own library, 0BSD (D21).
- **pytest** (the `dev` extra, tests only): MIT.

## Software it fetches for the client machines (never included, never run by this plugin)

Fetched from their makers on the user's click into the user's store folder, and run by the machines that boot from
it. None is vendored or redistributed by this repository (D21):

- **iPXE** and **wimboot** (ipxe.org): GPL-2.0.
- **shim** (the distribution's Microsoft-signed build): BSD-2-Clause. **GRUB** (the distribution's signed build): GPL-3.0.
- **memtest86+**: GPL-2.0. The distributions' kernels: GPL-2.0; their installers: the distributions' own terms.
- ISOs and Windows images: the user's own, under their makers' terms.
