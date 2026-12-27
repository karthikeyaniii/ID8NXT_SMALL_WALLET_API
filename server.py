"""HTTP layer for the wallet. Run with:  python server.py

    POST /accounts                  {"name": "Asha"}            -> 201 account
    GET  /accounts/{id}                                         -> 200 account
    POST /accounts/{id}/deposits    {"amount": 5000}            -> 201 deposit
    POST /transfers                 {"from_account_id": 1,
                                     "to_account_id": 2,
                                     "amount": 2500}            -> 201 transfer

Any POST may carry an `Idempotency-Key` header. Repeating a request with the
same key returns the saved response (with `Idempotent-Replayed: true`) and does
not move money again.
"""

import json
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from wallet import Wallet, WalletError, invalid

MAX_BODY_BYTES = 64 * 1024


class WalletHandler(BaseHTTPRequestHandler):
    wallet = None  # set by make_server
    timeout = 10  # seconds; a client that stalls mid-request is dropped

    # --- routing ------------------------------------------------------------

    def _host_allowed(self):
        """Refuse requests addressed to a hostname we don't serve.

        A DNS-rebinding page can make the browser treat it as same-origin with
        this server, but the browser still sends the attacker's hostname in
        `Host`. Checking `Host` (and `Origin`, when sent) defeats that.
        """
        def hostname(value):
            value = value.split("://", 1)[-1].split("/", 1)[0]
            if value.startswith("["):  # IPv6 literal like [::1]:8000
                return value[1:].split("]", 1)[0].lower()
            return value.rsplit(":", 1)[0].lower() if ":" in value else value.lower()

        host = self.headers.get("Host")
        if host is None or hostname(host) not in self.allowed_hosts:
            return False
        origin = self.headers.get("Origin")
        return origin is None or hostname(origin) in self.allowed_hosts

    def _refuse_host(self):
        self._send(403, {"error": {"code": "forbidden_host", "message": "unexpected Host or Origin"}})

    def do_GET(self):
        if not self._host_allowed():
            return self._refuse_host()
        match = re.fullmatch(r"/accounts/(\d+)", self.path)
        if match:
            return self._handle(lambda: (200, self.wallet.get_account(int(match[1])), False))
        if self.path == "/health":
            return self._send(200, {"status": "ok"})
        self._send(404, {"error": {"code": "not_found", "message": "no such route"}})

    def do_POST(self):
        if not self._host_allowed():
            return self._refuse_host()
        key =self.headers.get("Idempotency-Key")
        if key is not None and not (1 <= len(key) <= 255):
            return self._send_error(invalid("Idempotency-Key must be 1-255 characters"))

        if self.path == "/accounts":
            return self._handle(lambda: self.wallet.create_account(
                name=self._body().get("name", ""), idempotency_key=key))

        match = re.fullmatch(r"/accounts/(\d+)/deposits", self.path)
        if match:
            return self._handle(lambda: self.wallet.deposit(
                int(match[1]), self._body().get("amount"), idempotency_key=key))

        if self.path == "/transfers":
            def transfer():
                body = self._body()
                return self.wallet.transfer(
                    body.get("from_account_id"),
                    body.get("to_account_id"),
                    body.get("amount"),
                    idempotency_key=key,
                )
            return self._handle(transfer)

        self._send(404, {"error": {"code": "not_found", "message": "no such route"}})

    # --- helpers ------------------------------------------------------------

    def _body(self):
        # Requiring JSON means a browser on another site can't send a "simple"
        # cross-site POST here; it would need a CORS preflight we never approve.
        content_type = (self.headers.get("Content-Type") or "").split(";")[0].strip()
        if content_type != "application/json":
            raise WalletError(415, "unsupported_media_type",
                              "Content-Type must be application/json", stored=False)
        header = self.headers.get("Content-Length") or "0"
        if not header.isascii() or not header.isdigit():
            raise invalid("Content-Length must be a non-negative integer")
        length = int(header)
        if length > MAX_BODY_BYTES:
            raise invalid("request body too large")
        raw = self.rfile.read(length) if length else b"{}"
        try:
            body = json.loads(raw)
        except ValueError:
            raise invalid("request body must be valid JSON")
        if not isinstance(body, dict):
            raise invalid("request body must be a JSON object")
        return body

    def _handle(self, action):
        try:
            status, body, replayed = action()
        except WalletError as error:
            return self._send_error(error)
        except Exception:  # never leak internals; log and return a plain 500
            self.log_error("unhandled error on %s %s", self.command, self.path)
            import traceback
            traceback.print_exc()
            return self._send(500, {"error": {"code": "internal", "message": "internal error"}})
        self._send(status, body, {"Idempotent-Replayed": "true"} if replayed else None)

    def _send_error(self, error):
        self._send(error.status, error.body())

    def _send(self, status, body, headers=None):
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(data)


def make_server(db_path, host="127.0.0.1", port=8000, allowed_hosts=()):
    allowed = {"127.0.0.1", "localhost", "::1", *(h.strip().lower() for h in allowed_hosts if h.strip())}
    handler = type("Handler", (WalletHandler,), {"wallet": Wallet(db_path), "allowed_hosts": allowed})
    return ThreadingHTTPServer((host, port), handler)


if __name__ == "__main__":
    db_path = os.environ.get("WALLET_DB", "wallet.db")
    host = os.environ.get("HOST", "127.0.0.1")
    port = int(os.environ.get("PORT", "8000"))
    # Extra hostnames to serve, e.g. ALLOWED_HOSTS=wallet.example.com when deployed.
    extra_hosts = os.environ.get("ALLOWED_HOSTS", "").split(",")
    server = make_server(db_path, host, port, extra_hosts)
    print(f"wallet API on http://{host}:{port}  (data in {db_path})")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
