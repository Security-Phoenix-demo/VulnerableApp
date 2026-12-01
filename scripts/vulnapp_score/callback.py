"""Local callback listener for out-of-band proofs (SSRF, XXE, RFI).

The listener runs on the prober's host; the app (in Docker) reaches it through
VULNAPP_SCORE_CALLBACK_HOST (default host.docker.internal). Every attempt
carries its own nonce, and hits are recorded per nonce, so a late hit from one
attempt can never credit another. The listener answers every GET with a body
naming the nonces it saw ("vulnapp-score served <nonce>"), which an app that
includes remote content (RFI) will echo back. That body is also a valid
comment inside an XML DTD.
"""
import os
import re
import secrets
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Iterator, Optional, Set

CALLBACK_HOST_ENV = "VULNAPP_SCORE_CALLBACK_HOST"
CALLBACK_BIND_ENV = "VULNAPP_SCORE_CALLBACK_BIND"
DEFAULT_CALLBACK_HOST = "host.docker.internal"
CB = "{cb}"  # placeholder in payloads, replaced by the listener's base URL
NONCE_RE = re.compile(r"vsn[0-9a-f]{16}")
_LOOPBACK = ("127.0.0.1", "localhost", "::1")


def new_nonce() -> str:
    """A fresh per-attempt nonce, e.g. 'vsn0123456789abcdef'."""
    return "vsn" + secrets.token_hex(8)


def served_marker(nonce: str) -> str:
    """Text the listener serves for a nonce; seen in a response only if the app included it."""
    return f"vulnapp-score served {nonce}"


def nonce_of(payload: str) -> Optional[str]:
    m = NONCE_RE.search(payload or "")
    return m.group(0) if m else None


def fill(ctx: dict, template: str) -> str:
    """Replace the {cb} placeholder with the running listener's base URL."""
    return template.replace(CB, str(ctx.get("callback_base", "")))


def hit_for(ctx: dict, payload: str) -> Optional[str]:
    """The payload's nonce if the listener was hit with it during this probe."""
    nonce = nonce_of(payload)
    hits = ctx.get("callback_hits") or set()
    return nonce if nonce is not None and nonce in hits else None


@contextmanager
def callback_listener() -> Iterator[dict]:
    """Yield {"callback_base", "callback_hits"} while a listener runs on an ephemeral port."""
    host = os.environ.get(CALLBACK_HOST_ENV) or DEFAULT_CALLBACK_HOST
    bind = os.environ.get(CALLBACK_BIND_ENV) or ("127.0.0.1" if host in _LOOPBACK else "0.0.0.0")
    hits: Set[str] = set()
    lock = threading.Lock()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args: object) -> None:
            pass

        def do_GET(self) -> None:
            found = NONCE_RE.findall(self.path)
            with lock:  # recorded before answering, so the app's response comes after the hit
                hits.update(found)
            data = ("<!-- " + " ".join(served_marker(n) for n in found) + " -->").encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    server = ThreadingHTTPServer((bind, 0), Handler)
    server.daemon_threads = True
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield {"callback_base": f"http://{host}:{server.server_address[1]}", "callback_hits": hits}
    finally:
        server.shutdown()
        server.server_close()
