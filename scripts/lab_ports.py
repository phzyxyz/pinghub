"""Loopback port reservations for disposable HTTPS and HTTP/3 listeners."""
from contextlib import ExitStack
import errno
import socket


def reserve_tls_port(sockets):
    # Windows can exclude different ranges for UDP and TCP. Let the UDP
    # allocator pick a usable port before checking the matching TCP port.
    for _ in range(32):
        with ExitStack() as pair:
            udp = pair.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            tcp = pair.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
            try:
                udp.bind(("127.0.0.1", 0))
                tcp.bind(udp.getsockname())
            except OSError as exc:
                if exc.errno != errno.EADDRINUSE and getattr(exc, "winerror", None) not in (10013, 10048):
                    raise
                last_error = exc
                continue
            sockets.enter_context(pair.pop_all())
            return tcp.getsockname()[1]
    raise RuntimeError("No shared TCP and UDP loopback port available after 32 attempts") from last_error
