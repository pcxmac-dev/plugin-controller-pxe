"""The listeners: proxyDHCP on UDP 67 and 4011, TFTP on UDP 69, each a thread over a socket bound to the boot
network's address (D56: on the Windows host, no container). Started only by a confirmed step on the plugin's page,
stopped by the page, by the app's stop (app_stopping) or when the Controller detaches the plugin; nothing of it is
left running after `stop` returns.

Bound to the address the user names, not to 0.0.0.0: on Windows a socket bound to an interface's address receives the
broadcasts arriving on that interface, so the other networks of this machine are never answered. (On Linux that needs
SO_BINDTODEVICE, root: Linux hosting is not in D56.)

A TFTP transfer is a thread of its own over a new socket on an ephemeral port (RFC 1350's transfer identifier: the
protocol's, not a port of Liminal's), at most MAX_TRANSFERS at once. Sockets come from `socket_factory` (socket.socket;
a test's stand-in), so no test ever opens one."""
from __future__ import annotations

import socket
import threading
import time
from collections import deque

from . import dhcp, tftp

MAX_TRANSFERS = 32
EVENTS = 200
POLL_S = 0.5  # how often a listener looks at the stop flag
JOIN_S = 5.0
PORTS = (dhcp.SERVER_PORT, dhcp.PROXY_PORT, 69)


class Service:
    def __init__(self, socket_factory=None, clock=time.time):
        self._socket = socket_factory or socket.socket
        self._clock = clock
        self._stop = threading.Event()
        self._threads: list[threading.Thread] = []
        self._moving: list[threading.Thread] = []  # the transfers' threads
        self._tlock = threading.Lock()
        self._sockets: list = []
        self._transfers = threading.BoundedSemaphore(MAX_TRANSFERS)
        self._lock = threading.Lock()
        self.events: deque = deque(maxlen=EVENTS)
        self.running = False
        self.address = ""

    def note(self, words: str) -> None:
        self.events.append((self._clock(), words[:300]))

    def _udp(self, address: str, port: int, broadcast: bool = False):
        s = self._socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            if broadcast:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            s.bind((address, port))
            s.settimeout(POLL_S)
        except Exception:
            s.close()
            raise
        return s

    def start(self, address: str, dhcp_config, tftp_resolve=None) -> None:
        """Bind the ports on `address` and start their threads. `dhcp_config()` gives the current dhcp.Config,
        `tftp_resolve(rel)` (reader, closer, size) or raises tftp.TftpRefused; None when the boot programs are on
        another machine's TFTP server, and then 69 is not bound. Any port that cannot be bound stops the others
        again (OSError raised, in words)."""
        with self._lock:
            if self.running:
                raise RuntimeError(f"already listening on {self.address}")
            self._stop.clear()
            ports = PORTS if tftp_resolve is not None else PORTS[:2]
            opened = []
            try:
                for port in ports:
                    opened.append(self._udp(address, port, broadcast=port == dhcp.SERVER_PORT))
            except OSError as e:
                for s in opened:
                    s.close()
                raise OSError(f"could not listen on {address} (UDP {', '.join(map(str, ports))}): {e}") from None
            self._sockets = opened
            self._threads = [
                threading.Thread(target=self._dhcp_loop, args=(opened[0], dhcp.SERVER_PORT, dhcp_config),
                                 name="pxe-proxydhcp-67", daemon=True),
                threading.Thread(target=self._dhcp_loop, args=(opened[1], dhcp.PROXY_PORT, dhcp_config),
                                 name="pxe-proxydhcp-4011", daemon=True),
            ]
            if tftp_resolve is not None:
                self._threads.append(threading.Thread(target=self._tftp_loop, args=(opened[2], address, tftp_resolve),
                                                      name="pxe-tftp", daemon=True))
            self.running, self.address = True, address
            for t in self._threads:
                t.start()
            self.note(f"listening on {address}: UDP 67, 4011 (proxyDHCP)"
                      + (" and 69 (TFTP)" if tftp_resolve is not None else "; TFTP is another machine's"))

    def stop(self) -> bool:
        """Stop every listener and transfer; whether all threads ended within JOIN_S each."""
        with self._lock:
            if not self.running:
                return True
            self._stop.set()
            for s in self._sockets:
                try:
                    s.close()
                except OSError:
                    pass
            ended = True
            for group in ("listeners", "transfers"):  # the listeners first: then no transfer starts after
                if group == "listeners":
                    threads = self._threads
                else:
                    with self._tlock:
                        threads, self._moving = self._moving, []
                for t in threads:
                    if t is not threading.current_thread():
                        t.join(JOIN_S)
                        ended = ended and not t.is_alive()
            self._threads, self._sockets = [], []
            self.running = False
            self.note("stopped" if ended else "stopped, a transfer still ending")
            return ended

    def _dhcp_loop(self, sock, port: int, config) -> None:
        while not self._stop.is_set():
            try:
                data, src = sock.recvfrom(1500)
            except TimeoutError:
                continue
            except OSError:
                return
            try:
                reply = dhcp.answer(data, port, src, config())
            except dhcp.Refused as e:
                self.note(f"proxyDHCP {port}: {e}")
                continue
            try:
                sock.sendto(reply.data, reply.to)
                self.note(f"proxyDHCP {port}: {reply.mac} told {reply.boot_file}")
            except OSError as e:
                self.note(f"proxyDHCP {port}: {reply.mac}: not sent ({e})")

    def _tftp_loop(self, sock, address: str, resolve) -> None:
        while not self._stop.is_set():
            try:
                data, src = sock.recvfrom(1500)
            except TimeoutError:
                continue
            except OSError:
                return
            try:
                req = tftp.parse_request(data)
                rel = tftp.clean_path(req.filename)
                read, close, size = resolve(rel)
            except tftp.TftpRefused as e:
                self._send(sock, tftp.error(e.code, str(e)), src)
                self.note(f"TFTP {src[0]}: {e}")
                continue
            if not self._transfers.acquire(blocking=False):
                close()
                self._send(sock, tftp.error(0, "busy: too many transfers"), src)
                continue
            t = threading.Thread(target=self._transfer, args=(address, src, rel, tftp.Transfer(read, size, req.options),
                                                              close), name="pxe-tftp-transfer", daemon=True)
            with self._tlock:
                self._moving = [x for x in self._moving if x.is_alive()]
                self._moving.append(t)
            t.start()

    def _send(self, sock, data: bytes, to) -> None:
        try:
            sock.sendto(data, to)
        except OSError:
            pass

    def _transfer(self, address: str, peer, rel: str, transfer, close) -> None:
        s = None
        try:
            s = self._udp(address, 0)
            done = tftp.serve_transfer(s, peer, transfer, self._stop.is_set)
            self.note(f"TFTP {peer[0]}: {rel} {'sent' if done else 'not finished'}")
        except OSError as e:
            self.note(f"TFTP {peer[0]}: {rel}: {e}")
        finally:
            close()
            if s is not None:
                s.close()
            self._transfers.release()
