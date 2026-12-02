from __future__ import annotations

import socket

DEFAULT_CONTROL_ADDR = ("127.0.0.1", 9051)


class TorControlError(RuntimeError):
    pass


def new_identity(
    addr: tuple[str, int] = DEFAULT_CONTROL_ADDR,
    password: str | None = None,
    timeout: float = 5.0,
) -> None:
    """Requests a fresh Tor circuit (SIGNAL NEWNYM) over the control port, so
    the controller can schedule a new circuit. An accepted request does not
    establish which circuit or exit relay the next connection will use.

    Hand-rolled rather than depending on `stem`: this is the entire protocol
    robinshood needs — connect, AUTHENTICATE, SIGNAL NEWNYM, read two "250"
    lines — not worth a dependency for.
    """
    try:
        with socket.create_connection(addr, timeout=timeout) as sock:
            fh = sock.makefile("rw", encoding="ascii", newline="\r\n")
            fh.write(f'AUTHENTICATE "{password or ""}"\r\n')
            fh.flush()
            resp = fh.readline()
            if not resp.startswith("250"):
                raise TorControlError(
                    f"Tor control authentication failed at {addr[0]}:{addr[1]} "
                    f"— check $ROBINSHOOD_TOR_CONTROL_PASSWORD against torrc's HashedControlPassword."
                )

            fh.write("SIGNAL NEWNYM\r\n")
            fh.flush()
            resp = fh.readline()
            if not resp.startswith("250"):
                raise TorControlError("Tor NEWNYM signal failed")
    except OSError as exc:
        raise TorControlError(
            f"could not reach Tor's control port at {addr[0]}:{addr[1]} — is Tor running "
            f"with `ControlPort 9051` enabled in torrc? ({exc})"
        ) from None


def require_rotation_proxy(proxy: str | None) -> None:
    """Require a configured SOCKS endpoint before sending a control request."""
    from urllib.parse import urlsplit

    try:
        url = urlsplit(proxy or "")
        if url.scheme in {"socks5", "socks5h"} and url.hostname and url.port:
            return
    except ValueError:
        pass
    raise TorControlError("Tor rotation requires a configured SOCKS proxy with a host and port")
