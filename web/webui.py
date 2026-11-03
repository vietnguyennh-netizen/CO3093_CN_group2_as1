"""webui.py - Minimal HTTP/1.1 server built on raw sockets (no http.server, no frameworks).

It serves web/index.html and a tiny JSON API for the browser UI (client-side JavaScript
only). The browser polls GET /api/state; there are no WebSockets.

Security: listens on 127.0.0.1 only, checks the Host header (anti DNS-rebinding) and
requires a custom header on POST requests (anti CSRF).
"""
import json
import logging
import mimetypes
import os
import socket
import tempfile
import threading
from urllib.parse import parse_qs, unquote, urlsplit

log = logging.getLogger("vc.web")
MAX_HEADER = 64 * 1024
MAX_BODY = 40 * 1024 * 1024
REASONS = {200: "OK", 400: "Bad Request", 403: "Forbidden", 404: "Not Found", 413: "Payload Too Large",
           500: "Internal Server Error"}


class WebUI:
    def __init__(self, core, host, port, web_dir):
        self.core, self.host, self.port, self.web_dir = core, host, port, web_dir
        self.tmp = tempfile.mkdtemp(prefix="vc-upload-")
        self.srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind((host, port))
        self.srv.listen(32)
        self.srv.settimeout(0.5)
        self.running = True

    def serve_forever(self):
        while self.running:
            try:
                conn, _ = self.srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def stop(self):
        self.running = False
        self.srv.close()

    # ------------------------------------------------------------------ HTTP plumbing
    def _read_request(self, conn):
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = conn.recv(8192)
            if not chunk:
                return None
            buf += chunk
            if len(buf) > MAX_HEADER:
                return None
        head, _, rest = buf.partition(b"\r\n\r\n")
        lines = head.decode("latin-1").split("\r\n")
        try:
            method, target, _ver = lines[0].split(" ", 2)
        except ValueError:
            return None
        headers = {}
        for ln in lines[1:]:
            k, _, v = ln.partition(":")
            headers[k.strip().lower()] = v.strip()
        length = int(headers.get("content-length", "0") or 0)
        if length > MAX_BODY:
            return method, target, headers, None
        body = bytearray(rest)
        while len(body) < length:
            chunk = conn.recv(min(65536, length - len(body)))
            if not chunk:
                return None
            body += chunk
        return method, target, headers, bytes(body[:length])

    @staticmethod
    def _respond(conn, status, body=b"", ctype="application/json", extra=None):
        if isinstance(body, (dict, list)):
            body = json.dumps(body).encode("utf-8")
        elif isinstance(body, str):
            body = body.encode("utf-8")
        head = [f"HTTP/1.1 {status} {REASONS.get(status, '')}", f"Content-Type: {ctype}",
                f"Content-Length: {len(body)}", "Cache-Control: no-store", "Connection: close",
                "X-Content-Type-Options: nosniff"]
        head += [f"{k}: {v}" for k, v in (extra or {}).items()]
        conn.sendall(("\r\n".join(head) + "\r\n\r\n").encode("latin-1") + body)

    def _handle(self, conn):
        try:
            conn.settimeout(60)
            req = self._read_request(conn)
            if req is None:
                return self._respond(conn, 400, {"ok": False, "error": "bad request"})
            method, target, headers, body = req
            if body is None:
                return self._respond(conn, 413, {"ok": False, "error": "body too large"})
            host = headers.get("host", "").split(":")[0]
            if host not in ("127.0.0.1", "localhost", "[::1]"):
                return self._respond(conn, 403, {"ok": False, "error": "bad host"})
            if method == "POST" and headers.get("x-vc-client") != "1":
                return self._respond(conn, 403, {"ok": False, "error": "missing X-VC-Client header"})
            self._route(conn, method, urlsplit(target), body)
        except (ConnectionError, socket.timeout):
            pass
        except Exception:
            log.exception("web handler error")
            try:
                self._respond(conn, 500, {"ok": False, "error": "internal error"})
            except OSError:
                pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    # ------------------------------------------------------------------ routes
    @staticmethod
    def _result(res):
        ok, info = res
        return {"ok": True, "info": info} if ok else {"ok": False, "error": info}

    def _route(self, conn, method, url, body):
        path, q, core = url.path, parse_qs(url.query), self.core
        if method == "GET":
            if path in ("/", "/index.html"):
                with open(os.path.join(self.web_dir, "index.html"), "rb") as f:
                    return self._respond(conn, 200, f.read(), "text/html; charset=utf-8")
            if path == "/api/state":
                try:
                    since = int(q.get("since", ["0"])[0])
                except ValueError:
                    since = 0
                return self._respond(conn, 200, core.snapshot(since))
            if path.startswith("/download/"):
                fpath, name = core.get_download(unquote(path[len("/download/"):]))
                if not fpath:
                    return self._respond(conn, 404, {"ok": False, "error": "not found"})
                with open(fpath, "rb") as f:
                    data = f.read()
                ctype = mimetypes.guess_type(name)[0] or "application/octet-stream"
                safe = name.encode("ascii", "replace").decode().replace('"', "_")
                return self._respond(conn, 200, data, ctype,
                                     {"Content-Disposition": f'attachment; filename="{safe}"'})
            return self._respond(conn, 404, {"ok": False, "error": "not found"})

        if method != "POST":
            return self._respond(conn, 404, {"ok": False, "error": "not found"})
        if path == "/api/file":                                  # raw body = file bytes
            to, name = q.get("to", [""])[0], q.get("name", ["file"])[0]
            tmp = os.path.join(self.tmp, os.urandom(6).hex())
            with open(tmp, "wb") as f:
                f.write(body)
            res = core.send_file(to, tmp, name=name, cleanup=True)
            if not res[0]:
                os.remove(tmp)
            return self._respond(conn, 200, self._result(res))
        try:
            j = json.loads(body.decode("utf-8") or "{}")
        except ValueError:
            return self._respond(conn, 400, {"ok": False, "error": "invalid JSON"})
        if path == "/api/login":
            res = core.login(str(j.get("username", "")).strip(), str(j.get("password", "")))
        elif path == "/api/logout":
            core.logout()
            res = (True, "")
        elif path == "/api/chat":
            res = core.send_chat(str(j.get("text", "")))
        elif path == "/api/dm":
            res = core.send_dm(str(j.get("to", "")), str(j.get("text", "")))
        elif path == "/api/status":
            res = core.set_status(str(j.get("status", "")))
        elif path == "/api/typing":
            core.send_typing(j.get("to"))
            res = (True, "")
        elif path == "/api/file/respond":
            res = core.respond_file(str(j.get("id", "")), bool(j.get("accept")))
        else:
            return self._respond(conn, 404, {"ok": False, "error": "not found"})
        self._respond(conn, 200, self._result(res))
