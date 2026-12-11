"""The boot files on disk, under the store folder the user names (PXE_STORE), and the check that a file is the one
pinned before it is served (its sha256, read once per size and change time).

    <store>/tftp/bios/undionly.kpxe      tftp/x64/ipxe.efi   tftp/x64/shimx64.efi   tftp/x64/grubx64.efi   tftp/arm64/...
    <store>/tools/wimboot
    <store>/images/<image>/<file>

A file is served only when its bytes hash to the value pinned for it: an image's files by the model (model.File),
the boot programs and wimboot by the pins (PXE_PINS: store-relative path -> sha256)."""
from __future__ import annotations

import hashlib
import threading
from pathlib import Path

from .tftp import TftpRefused, clean_path, under

CHUNK = 1 << 20
MAX_CACHED = 256


class NotPinned(Exception):
    """A file that is not the one pinned (or has no pin), in words."""


class Store:
    def __init__(self, root: Path):
        self.root = Path(root)
        self._sums: dict[tuple[str, int, int], str] = {}
        self._lock = threading.Lock()

    def path(self, rel: str) -> Path:
        """The file at store-relative `rel`, which must stay under the store (TftpRefused, as for a TFTP name)."""
        return under(self.root, clean_path(rel))

    def sha256(self, path: Path) -> str:
        st = path.stat()
        key = (str(path), st.st_size, st.st_mtime_ns)
        with self._lock:
            if key in self._sums:
                return self._sums[key]
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(CHUNK), b""):
                h.update(chunk)
        digest = h.hexdigest()
        with self._lock:
            if len(self._sums) >= MAX_CACHED:
                self._sums.pop(next(iter(self._sums)))
            self._sums[key] = digest
        return digest

    def pinned(self, rel: str, sha256: str | None) -> Path:
        """The file at `rel` when its bytes are the pinned ones; NotPinned (or TftpRefused: missing, outside) else."""
        path = self.path(rel)
        if not sha256:
            raise NotPinned(f"{rel} has no pinned sha256: pin it on the Images tab before it is served")
        got = self.sha256(path)
        if got != sha256.lower():
            raise NotPinned(f"{rel} changed: its sha256 is {got[:12]}…, pinned {sha256[:12]}…")
        return path

    def exists(self, rel: str) -> bool:
        try:
            self.path(rel)
            return True
        except TftpRefused:
            return False
