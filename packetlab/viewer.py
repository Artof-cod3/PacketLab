"""Loopback-only viewer server (standard library only).

Routes
    GET /                          the UI shell
    GET /static/*                  css / js
    GET /api/scenarios             every scenario, as a summary
    GET /api/scenario/<id>         the full payload the UI animates
    GET /api/scenario/<id>/pcap    the same frames as a libpcap file
    GET /api/health                version and uptime

Binds 127.0.0.1 only: the payload describes your lab's addressing, and there is
no authentication to put in front of it.
"""

from __future__ import annotations

import json
import mimetypes
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from . import __version__, scenarios

STATIC_DIR = Path(__file__).resolve().parent / "dashboard" / "static"
STARTED = time.time()

CSP = (
    "default-src 'self'; img-src 'self' data:; style-src 'self'; "
    "script-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; "
    "frame-ancestors 'none'"
)


def make_handler() -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        server_version = "PacketLab"
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt: str, *args: Any) -> None:
            return

        # -- plumbing ---------------------------------------------------
        def _send(self, status: int, body: bytes, ctype: str, head: bool = False,
                  cache: str = "no-store", extra: dict[str, str] | None = None) -> None:
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", cache)
            self.send_header("Content-Security-Policy", CSP)
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            for name, value in (extra or {}).items():
                self.send_header(name, value)
            self.end_headers()
            if not head:
                self.wfile.write(body)

        def _json(self, payload: Any, status: int = 200, head: bool = False) -> None:
            self._send(status, json.dumps(payload).encode("utf-8"),
                       "application/json; charset=utf-8", head=head)

        def _host_ok(self) -> bool:
            host = (self.headers.get("Host") or "").split(":")[0]
            return host in ("127.0.0.1", "localhost", "[::1]", "::1")

        # -- GET --------------------------------------------------------
        def do_GET(self) -> None:  # noqa: N802
            self._get(head=False)

        def do_HEAD(self) -> None:  # noqa: N802
            self._get(head=True)

        def _get(self, head: bool) -> None:
            if not self._host_ok():
                return self._json({"error": "invalid host"}, 400, head=head)
            path = urlparse(self.path).path

            if path in ("/", "/index.html"):
                return self._serve_file(STATIC_DIR / "index.html", head=head)
            if path.startswith("/static/"):
                target = (STATIC_DIR / path[len("/static/"):]).resolve()
                if STATIC_DIR.resolve() not in target.parents:
                    return self._json({"error": "forbidden"}, 403, head=head)
                return self._serve_file(target, head=head)
            if path == "/api/scenarios":
                return self._json({
                    "scenarios": [
                        {
                            "id": s.id,
                            "title": s.title,
                            "summary": s.summary,
                            "duration": s.duration,
                            "steps": len(s.steps),
                        }
                        for s in scenarios.all_scenarios()
                    ]
                }, head=head)
            if path.startswith("/api/scenario/"):
                return self._scenario(path, head=head)
            if path == "/api/health":
                return self._json({
                    "ok": True,
                    "version": __version__,
                    "uptime_s": round(time.time() - STARTED, 1),
                }, head=head)
            self._json({"error": "not found"}, 404, head=head)

        def _scenario(self, path: str, head: bool = False) -> None:
            tail = path[len("/api/scenario/"):].strip("/")
            if not tail:
                return self._json({"error": "not found"}, 404, head=head)
            want_pcap = tail.endswith("/pcap")
            if want_pcap:
                tail = tail[:-len("/pcap")]
            try:
                scen = scenarios.get(tail)
            except KeyError as exc:
                return self._json({"error": exc.args[0]}, 404, head=head)
            if want_pcap:
                body = scen.capture()
                self._send(HTTPStatus.OK, body, "application/vnd.tcpdump.pcap",
                           head=head, cache="no-store",
                           extra={"Content-Disposition": f'attachment; filename="{scen.id}.pcap"'})
                return
            return self._json(scen.to_dict(), head=head)

        def _serve_file(self, target: Path, head: bool = False) -> None:
            if not target.is_file():
                return self._json({"error": "not found"}, 404, head=head)
            ctype, _ = mimetypes.guess_type(str(target))
            self._send(HTTPStatus.OK, target.read_bytes(),
                       ctype or "application/octet-stream", head=head, cache="no-cache")

    return Handler


def serve(port: int = 8790, open_browser: bool = True) -> None:
    httpd = ThreadingHTTPServer(("127.0.0.1", port), make_handler())
    httpd.daemon_threads = True
    url = f"http://127.0.0.1:{port}/"
    print(f"""
PacketLab {__version__}  -  viewer
  {url}
  {len(scenarios.SCENARIOS)} scenarios loaded
  Ctrl+C to stop
""", flush=True)
    if open_browser:
        try:
            import webbrowser
            webbrowser.open(url)
        except Exception:  # noqa: BLE001 - a missing browser must not stop the server
            pass
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nstopping")
    finally:
        httpd.server_close()


__all__ = ["serve", "make_handler"]
