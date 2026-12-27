"""HTTP layer for the wallet.

    python server.py                         serve on http://127.0.0.1:8000
    python server.py create-client NAME      print a new API key (--admin for admin)
    python server.py backup PATH             online copy of the database

Rules (authorization, money) live in wallet.py. This file handles transport:
routing, API-key authentication, rate limiting, request ids, structured
logs, metrics, TLS, and the Host/Origin/Content-Type checks.
"""

import argparse
import json
import logging
import os
import re
import ssl
import sys
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from wallet import Wallet, WalletError, invalid

MAX_BODY_BYTES = 64 * 1024
_REQUEST_ID = re.compile(r"[A-Za-z0-9._-]{1,64}")

access_log = logging.getLogger("wallet.access")


# --- rate limiting and metrics -------------------------------------------------


class RateLimiter:
    """Token bucket per caller: `burst` requests at once, refilled at `per_minute`."""

    def __init__(self, per_minute, burst, clock=time.monotonic):
        self.rate = per_minute / 60.0
        self.burst = burst
        self.clock = clock
        self.buckets = {}
        self.lock = threading.Lock()

    def allow(self, key):
        """Return (allowed, seconds until the next request would be allowed)."""
        now = self.clock()
        with self.lock:
            if len(self.buckets) > 100_000:  # drop idle callers so memory stays bounded
                self.buckets = {k: v for k, v in self.buckets.items() if now - v[1] < 600}
            tokens, last = self.buckets.get(key, (self.burst, now))
            tokens = min(self.burst, tokens + (now - last) * self.rate)
            if tokens >= 1:
                self.buckets[key] = (tokens - 1, now)
                return True, 0
            self.buckets[key] = (tokens, now)
            return False, max(1, int((1 - tokens) / self.rate + 0.999))


class Metrics:
    """Request counters and latency, rendered in Prometheus text format."""

    def __init__(self):
        self.lock = threading.Lock()
        self.requests = {}  # (method, route, status) -> count
        self.latency = {}  # route -> [sum_seconds, count]

    def observe(self, method, route, status, seconds):
        with self.lock:
            key = (method, route, status)
            self.requests[key] = self.requests.get(key, 0) + 1
            total = self.latency.setdefault(route, [0.0, 0])
            total[0] += seconds
            total[1] += 1

    def render(self):
        with self.lock:
            lines = [
                "# HELP wallet_http_requests_total HTTP requests by route and status.",
                "# TYPE wallet_http_requests_total counter",
            ]
            for (method, route, status), count in sorted(self.requests.items()):
                lines.append(
                    f'wallet_http_requests_total{{method="{method}",route="{route}",status="{status}"}} {count}'
                )
            lines += [
                "# HELP wallet_http_request_duration_seconds Time spent handling requests.",
                "# TYPE wallet_http_request_duration_seconds summary",
            ]
            for route, (seconds, count) in sorted(self.latency.items()):
                lines.append(f'wallet_http_request_duration_seconds_sum{{route="{route}"}} {seconds:.6f}')
                lines.append(f'wallet_http_request_duration_seconds_count{{route="{route}"}} {count}')
        return "\n".join(lines) + "\n"


# --- routes ------------------------------------------------------------------
# Each handler takes (handler, client, params, query) and returns
# (status, body, replayed). `body` is a dict, or a str for plain text.


def _int_query(query, name):
    values = query.get(name)
    if not values:
        return None
    if not values[0].isascii() or not values[0].isdigit():
        raise invalid(f"{name} must be a positive integer")
    return int(values[0])


def route_health(h, client, params, query):
    return 200, {"status": "ok"}, False


def route_create_client(h, client, params, query):
    new_client, api_key = h.wallet.create_client(h.body().get("name", ""), "user")
    return 201, {"client": new_client, "api_key": api_key}, False


def route_create_account(h, client, params, query):
    body = h.body()
    return h.wallet.create_account(
        client, name=body.get("name", ""), currency=body.get("currency", "INR"), **h.write_options()
    )


def route_get_account(h, client, params, query):
    return 200, h.wallet.get_account(client, params["account_id"]), False


def route_list_transactions(h, client, params, query):
    limit = _int_query(query, "limit")
    page = h.wallet.list_account_transactions(
        client, params["account_id"], limit=50 if limit is None else limit, cursor=_int_query(query, "cursor")
    )
    return 200, page, False


def route_deposit(h, client, params, query):
    return h.wallet.deposit(client, params["account_id"], h.body().get("amount"), **h.write_options())


def route_transfer(h, client, params, query):
    body = h.body()
    return h.wallet.transfer(
        client, body.get("from_account_id"), body.get("to_account_id"), body.get("amount"), **h.write_options()
    )


def route_get_transaction(h, client, params, query):
    return 200, h.wallet.get_transaction(client, params["transaction_id"]), False


def route_reverse(h, client, params, query):
    return h.wallet.reverse(client, params["transaction_id"], **h.write_options())


def route_reconciliation(h, client, params, query):
    return 200, h.wallet.reconcile(client), False


def route_metrics(h, client, params, query):
    if client["role"] != "admin":
        raise WalletError(403, "forbidden", "metrics need an admin client", stored=False)
    return 200, h.metrics.render(), False


# (method, path pattern, route name for logs and metrics, needs auth, handler)
ROUTES = [
    ("GET", r"/health", "health", False, route_health),
    ("POST", r"/v1/clients", "create_client", False, route_create_client),
    ("POST", r"/v1/accounts", "create_account", True, route_create_account),
    ("GET", r"/v1/accounts/(?P<account_id>[^/]+)", "get_account", True, route_get_account),
    ("GET", r"/v1/accounts/(?P<account_id>[^/]+)/transactions", "list_transactions", True, route_list_transactions),
    ("POST", r"/v1/accounts/(?P<account_id>[^/]+)/deposits", "deposit", True, route_deposit),
    ("POST", r"/v1/transfers", "transfer", True, route_transfer),
    ("GET", r"/v1/transactions/(?P<transaction_id>[^/]+)", "get_transaction", True, route_get_transaction),
    ("POST", r"/v1/transactions/(?P<transaction_id>[^/]+)/reversal", "reverse", True, route_reverse),
    ("GET", r"/v1/admin/reconciliation", "reconciliation", True, route_reconciliation),
    ("GET", r"/metrics", "metrics", True, route_metrics),
]


def _match(method, path):
    path_exists = False
    for route_method, pattern, name, needs_auth, handler in ROUTES:
        found = re.fullmatch(pattern, path)
        if found:
            path_exists = True
            if route_method == method:
                return (name, needs_auth, handler), found.groupdict()
    if path_exists:
        raise WalletError(405, "method_not_allowed", f"{method} is not supported here", stored=False)
    raise WalletError(404, "not_found", "no such route", stored=False)


# --- request handler -----------------------------------------------------------


class WalletHandler(BaseHTTPRequestHandler):
    # Set per server by make_server.
    wallet = None
    allowed_hosts = frozenset()
    limiter = None
    metrics = None
    tls = False

    timeout = 10  # seconds; a client that stalls mid-request is dropped

    def do_GET(self):
        self._dispatch()

    def do_POST(self):
        self._dispatch()

    def _dispatch(self):
        started = time.monotonic()
        supplied = self.headers.get("X-Request-Id", "")
        self.request_id = supplied if _REQUEST_ID.fullmatch(supplied) else uuid.uuid4().hex
        route_name, client, headers = "unmatched", None, {}

        try:
            if not self._host_allowed():
                raise WalletError(403, "forbidden_host", "unexpected Host or Origin", stored=False)
            url = urlsplit(self.path)
            (route_name, needs_auth, handler), params = _match(self.command, url.path)

            if needs_auth:
                client = self._authenticate()
            # Unauthenticated calls (including failed logins) share a per-IP
            # budget, which also slows down anyone guessing API keys.
            bucket = f"client:{client['id']}" if client else f"ip:{self.client_address[0]}"
            allowed, retry_after = self.limiter.allow(bucket)
            if not allowed:
                headers["Retry-After"] = str(retry_after)
                raise WalletError(429, "rate_limited", "too many requests; slow down", stored=False)
            if needs_auth and client is None:
                headers["WWW-Authenticate"] = "Bearer"
                raise WalletError(401, "unauthenticated", "send Authorization: Bearer <api key>", stored=False)

            status, body, replayed = handler(self, client, params, parse_qs(url.query))
            if replayed:
                headers["Idempotent-Replayed"] = "true"
        except WalletError as error:
            status, body = error.status, error.body()
        except Exception:
            access_log.exception("unhandled error request_id=%s", self.request_id)
            status, body = 500, {"error": {"code": "internal", "message": "internal error"}}

        self._send(status, body, headers)
        elapsed = time.monotonic() - started
        self.metrics.observe(self.command, route_name, status, elapsed)
        access_log.info(json.dumps({
            "request_id": self.request_id,
            "method": self.command,
            "route": route_name,
            "status": status,
            "client_id": client["id"] if client else None,
            "remote": self.client_address[0],
            "duration_ms": round(elapsed * 1000, 2),
        }))

    # --- helpers ---------------------------------------------------------------

    def _authenticate(self):
        scheme, _, token = (self.headers.get("Authorization") or "").partition(" ")
        if scheme.lower() != "bearer":
            return None
        return self.wallet.authenticate(token.strip())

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

    def write_options(self):
        key = self.headers.get("Idempotency-Key")
        if key is not None and not (1 <= len(key) <= 255 and key.isprintable()):
            raise invalid("Idempotency-Key must be 1-255 printable characters")
        return {"idempotency_key": key, "request_id": self.request_id}

    def body(self):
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

    def _send(self, status, body, headers):
        if isinstance(body, str):
            data, content_type = body.encode(), "text/plain; version=0.0.4"
        else:
            data, content_type = json.dumps(body).encode(), "application/json"
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Request-Id", self.request_id)
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        if self.tls:
            self.send_header("Strict-Transport-Security", "max-age=31536000")
        for name, value in headers.items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, format, *args):
        pass  # replaced by the structured access log in _dispatch


class WalletHTTPServer(ThreadingHTTPServer):
    """A threaded server that runs at most `max_workers` requests at once.

    When every slot is busy, the accept loop waits and new connections queue
    in the OS backlog, instead of each one getting a new thread.
    """

    daemon_threads = True

    def __init__(self, address, handler, max_workers):
        self._slots = threading.BoundedSemaphore(max_workers)
        super().__init__(address, handler)

    def process_request(self, request, client_address):
        self._slots.acquire()
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()


def make_server(
    db_path,
    host="127.0.0.1",
    port=8000,
    allowed_hosts=(),
    rate_per_minute=600,
    burst=100,
    max_workers=64,
    tls_cert=None,
    tls_key=None,
):
    allowed = {"127.0.0.1", "localhost", "::1", *(h.strip().lower() for h in allowed_hosts if h.strip())}
    wallet = Wallet(db_path)
    handler = type("Handler", (WalletHandler,), {
        "wallet": wallet,
        "allowed_hosts": frozenset(allowed),
        "limiter": RateLimiter(rate_per_minute, burst),
        "metrics": Metrics(),
        "tls": bool(tls_cert),
    })
    server = WalletHTTPServer((host, port), handler, max_workers)
    if tls_cert:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(tls_cert, tls_key)
        # Handshake in the worker thread (on first read), not in the accept
        # loop, so one slow client can't stall every other connection.
        server.socket = context.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
    server.wallet = wallet
    return server


# --- command line ----------------------------------------------------------------


def _purge_loop(wallet, stop, interval=3600):
    while not stop.wait(interval):
        try:
            removed = wallet.purge_expired_idempotency_keys()
            access_log.info(json.dumps({"event": "idempotency_purge", "removed": removed}))
        except Exception:
            access_log.exception("idempotency purge failed")


def serve(db_path):
    env = os.environ
    server = make_server(
        db_path,
        host=env.get("HOST", "127.0.0.1"),
        port=int(env.get("PORT", "8000")),
        # Extra hostnames to serve, e.g. ALLOWED_HOSTS=wallet.example.com when deployed.
        allowed_hosts=env.get("ALLOWED_HOSTS", "").split(","),
        rate_per_minute=int(env.get("RATE_LIMIT_PER_MINUTE", "600")),
        burst=int(env.get("RATE_LIMIT_BURST", "100")),
        max_workers=int(env.get("MAX_WORKERS", "64")),
        tls_cert=env.get("TLS_CERT_FILE"),
        tls_key=env.get("TLS_KEY_FILE"),
    )
    wallet = server.wallet

    admin_key = env.get("WALLET_ADMIN_KEY")
    if admin_key:
        wallet.ensure_client_with_key("admin", "admin", admin_key)
    elif not wallet.has_admin():
        _, key = wallet.create_client("admin", "admin")
        print(f"Created an admin client. Its API key is shown only once:\n\n  {key}\n", flush=True)

    stop = threading.Event()
    threading.Thread(target=_purge_loop, args=(wallet, stop), daemon=True).start()
    host, port = server.server_address[:2]
    scheme = "https" if env.get("TLS_CERT_FILE") else "http"
    print(f"wallet API on {scheme}://{host}:{port}  (data in {db_path})", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        stop.set()
        server.server_close()


def main(argv=None):
    parser = argparse.ArgumentParser(description="Small wallet API")
    parser.add_argument("--db", default=os.environ.get("WALLET_DB", "wallet.db"), help="SQLite file")
    commands = parser.add_subparsers(dest="command")
    commands.add_parser("serve", help="run the HTTP server (default)")
    create = commands.add_parser("create-client", help="create an API client and print its key")
    create.add_argument("name")
    create.add_argument("--admin", action="store_true", help="give the client the admin role")
    backup = commands.add_parser("backup", help="write a consistent copy of the database")
    backup.add_argument("dest")
    args = parser.parse_args(argv)

    logging.basicConfig(level=logging.INFO, format="%(message)s", stream=sys.stderr)
    if args.command in (None, "serve"):
        serve(args.db)
    elif args.command == "create-client":
        client, key = Wallet(args.db).create_client(args.name, "admin" if args.admin else "user")
        print(json.dumps({"client": client, "api_key": key}, indent=2))
    elif args.command == "backup":
        Wallet(args.db).backup(args.dest)
        print(f"backed up {args.db} to {args.dest}")


if __name__ == "__main__":
    main()
