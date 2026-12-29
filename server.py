"""HTTP layer for the wallet.

    python server.py                         serve on http://127.0.0.1:8000
    python server.py create-client NAME      print a new API key (--admin for admin)
    python server.py backup PATH             online copy of the database

Rules (authorization, money) live in wallet.py. This file handles transport:
routing, API-key authentication, rate limiting, request ids, structured
logs, metrics, TLS, and the Host/Origin/Content-Type checks.
"""

import argparse
import ipaddress
import json
import logging
import os
import re
import socket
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


# --- client address ---------------------------------------------------------------


def parse_networks(values):
    """'10.0.0.0/8, 127.0.0.1' -> [ip_network, ...]"""
    return [ipaddress.ip_network(v.strip(), strict=False) for v in values if v.strip()]


def _is_trusted(address, trusted):
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    return any(ip in network for network in trusted)


def client_ip(peer, forwarded_for, trusted):
    """The address to rate-limit: the peer, unless the peer is a trusted proxy.

    Behind a trusted proxy, walk X-Forwarded-For from the right (the end our
    own proxies appended) and take the first address that isn't one of our
    proxies. Entries further left are client-supplied and can be forged, so
    they are never used. From any other peer the header is ignored.
    """
    if not forwarded_for or not _is_trusted(peer, trusted):
        return peer
    for hop in reversed([h.strip() for h in forwarded_for.split(",")]):
        try:
            ipaddress.ip_address(hop)
        except ValueError:
            return peer  # malformed chain: fall back to the proxy itself
        if not _is_trusted(hop, trusted):
            return hop
    return peer


# --- request handler -----------------------------------------------------------


class WalletHandler(BaseHTTPRequestHandler):
    # Set per server by make_server.
    wallet = None
    allowed_hosts = frozenset()
    limiter = None
    signup_limiter = None
    metrics = None
    trusted_proxies = ()
    tls = False

    timeout = 10  # seconds; a client that stalls mid-request is dropped

    def do_GET(self):
        self._dispatch()

    def do_POST(self):
        self._dispatch()

    def _dispatch(self):
        started = time.monotonic()
        # Join every X-Forwarded-For line in order: reading only the first would
        # let a client's own forged line hide the one our proxy appended.
        forwarded = ",".join(self.headers.get_all("X-Forwarded-For") or []) or None
        self.client_ip = client_ip(self.client_address[0], forwarded, self.trusted_proxies)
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
            # Every request is charged to its IP, and authenticated ones to the
            # client too; both must allow it. So minting many keys from one IP
            # doesn't buy more requests, and failed logins slow key guessing.
            # Anonymous traffic has its own per-IP bucket so it can't use up
            # the budget of authenticated clients behind the same IP.
            # Signups have their own much smaller budget.
            ip = self.client_ip
            allowed, retry_after = self.limiter.allow(f"{'ip' if client else 'anon'}:{ip}")
            if allowed and client:
                allowed, retry_after = self.limiter.allow(f"client:{client['id']}")
            if allowed and route_name == "create_client":
                allowed, retry_after = self.signup_limiter.allow(f"ip:{ip}")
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
            "remote": self.client_ip,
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
    """A threaded server with hard limits on connections.

    - At most `max_workers` connections are handled at once. When all slots
      are busy for a second, a new connection is closed instead of queued.
    - At most `max_per_ip` of those slots can belong to one IP, so one client
      can't take them all.
    - Each connection has an absolute `deadline` covering the TLS handshake,
      headers and body. The per-read timeout alone doesn't stop a client that
      sends one byte every few seconds.
    """

    daemon_threads = True

    def __init__(self, address, handler, max_workers, max_per_ip, deadline, trusted_proxies=()):
        self._slots = threading.BoundedSemaphore(max_workers)
        self._per_ip = {}
        self._per_ip_lock = threading.Lock()
        self.max_per_ip = max_per_ip
        self.trusted_proxies = trusted_proxies
        self.deadline = deadline
        super().__init__(address, handler)

    def handle_error(self, request, client_address):
        if isinstance(sys.exc_info()[1], OSError):
            return  # the client went away, or we cut it off at the deadline
        access_log.exception("error on connection from %s", client_address[0])

    def _release_ip(self, ip):
        with self._per_ip_lock:
            self._per_ip[ip] -= 1
            if not self._per_ip[ip]:
                del self._per_ip[ip]

    def process_request(self, request, client_address):
        ip = client_address[0]
        # A trusted proxy carries many users' connections, so it is exempt.
        cap = self.max_per_ip if not _is_trusted(ip, self.trusted_proxies) else float("inf")
        with self._per_ip_lock:
            if self._per_ip.get(ip, 0) >= cap:
                self.shutdown_request(request)
                return
            self._per_ip[ip] = self._per_ip.get(ip, 0) + 1
        if not self._slots.acquire(timeout=1):
            self._release_ip(ip)
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._slots.release()
            self._release_ip(ip)
            raise

    def process_request_thread(self, request, client_address):
        def cut_off():
            try:
                request.shutdown(socket.SHUT_RDWR)  # unblocks any pending read
            except OSError:
                pass

        timer = threading.Timer(self.deadline, cut_off)
        timer.daemon = True
        timer.start()
        try:
            super().process_request_thread(request, client_address)
        finally:
            timer.cancel()
            self._slots.release()
            self._release_ip(client_address[0])


def make_server(
    db_path,
    host="127.0.0.1",
    port=8000,
    allowed_hosts=(),
    rate_per_minute=600,
    burst=100,
    signups_per_hour=20,
    max_workers=64,
    max_per_ip=16,
    deadline=30,
    trusted_proxies=(),
    tls_cert=None,
    tls_key=None,
):
    proxies = parse_networks(trusted_proxies)
    allowed = {"127.0.0.1", "localhost", "::1", *(h.strip().lower() for h in allowed_hosts if h.strip())}
    wallet = Wallet(db_path)
    handler = type("Handler", (WalletHandler,), {
        "wallet": wallet,
        "allowed_hosts": frozenset(allowed),
        "limiter": RateLimiter(rate_per_minute, burst),
        "signup_limiter": RateLimiter(signups_per_hour / 60.0, burst=5),
        "metrics": Metrics(),
        "tls": bool(tls_cert),
        "trusted_proxies": proxies,
    })
    server = WalletHTTPServer((host, port), handler, max_workers, max_per_ip, deadline, proxies)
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


def _reconcile_loop(wallet, stop, interval=3600):
    """Check ledger invariants at startup and on a schedule; alert through logs."""
    while not stop.is_set():
        try:
            report = wallet._reconcile_invariants()
            if report["ok"]:
                access_log.info(json.dumps({"event": "ledger_reconciliation_ok", "report": report}))
            else:
                access_log.critical(json.dumps({"event": "ledger_reconciliation_failed", "report": report}))
        except Exception:
            access_log.exception("ledger reconciliation failed to run")
        if stop.wait(interval):
            break


def write_bootstrap_admin_key(wallet, db_path):
    """Create the first admin and put its key in a new owner-only file.

    The key never goes to stdout, where it would end up in log collectors.
    O_EXCL refuses to overwrite an existing file (or follow a planted symlink).
    """
    key_path = db_path + ".admin-key"
    try:
        fd = create_private_file(key_path)
    except FileExistsError:
        raise SystemExit(
            f"{key_path} exists but the database has no active admin. "
            "Remove the file, or set WALLET_ADMIN_KEY."
        )
    except OSError as error:
        raise SystemExit(f"could not create a private {key_path} ({error}); set WALLET_ADMIN_KEY instead")
    _, key = wallet.create_client("admin", "admin")
    with os.fdopen(fd, "w") as f:
        f.write(key + "\n")
    return key_path


def create_private_file(path):
    """Create a new file that only the current user can open; return a write fd.

    The permissions are part of the creation call itself, so there is never a
    moment when the file exists with looser access. Fails if `path` exists.
    """
    if os.name != "nt":
        # The mode is applied atomically at creation (umask can only narrow it).
        return os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    return _create_private_file_windows(path)


def _create_private_file_windows(path):
    # On Windows the os.open mode only sets the read-only flag, and the file
    # would inherit its folder's ACL. Instead, pass CreateFileW a protected
    # DACL granting full control to the current user's SID and nobody else.
    # Calling the Win32 API directly also avoids launching icacls/whoami,
    # which Windows would look up in the current directory first.
    import ctypes
    import msvcrt
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)

    class SECURITY_ATTRIBUTES(ctypes.Structure):
        _fields_ = [
            ("nLength", wintypes.DWORD),
            ("lpSecurityDescriptor", wintypes.LPVOID),
            ("bInheritHandle", wintypes.BOOL),
        ]

    kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.LocalFree.argtypes = [wintypes.LPVOID]
    kernel32.CreateFileW.restype = wintypes.HANDLE
    kernel32.CreateFileW.argtypes = [
        wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.POINTER(SECURITY_ATTRIBUTES),
        wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE,
    ]
    advapi32.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
    advapi32.GetTokenInformation.argtypes = [
        wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD),
    ]
    advapi32.ConvertSidToStringSidW.argtypes = [wintypes.LPVOID, ctypes.POINTER(wintypes.LPWSTR)]
    advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
        wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(wintypes.LPVOID), ctypes.POINTER(wintypes.DWORD),
    ]

    def fail():
        raise ctypes.WinError(ctypes.get_last_error())

    # 1. The current user's SID, from the process token.
    TOKEN_QUERY, TOKEN_USER_CLASS = 0x0008, 1
    token = wintypes.HANDLE()
    if not advapi32.OpenProcessToken(kernel32.GetCurrentProcess(), TOKEN_QUERY, ctypes.byref(token)):
        fail()
    try:
        size = wintypes.DWORD()
        advapi32.GetTokenInformation(token, TOKEN_USER_CLASS, None, 0, ctypes.byref(size))
        buffer = ctypes.create_string_buffer(size.value)
        if not advapi32.GetTokenInformation(token, TOKEN_USER_CLASS, buffer, size, ctypes.byref(size)):
            fail()
        sid = ctypes.cast(buffer, ctypes.POINTER(wintypes.LPVOID))[0]  # TOKEN_USER.User.Sid
        sid_text = wintypes.LPWSTR()
        if not advapi32.ConvertSidToStringSidW(sid, ctypes.byref(sid_text)):
            fail()
        try:
            user_sid = sid_text.value
        finally:
            kernel32.LocalFree(sid_text)
    finally:
        kernel32.CloseHandle(token)

    # 2. A protected DACL ("P": nothing inherited) with one ACE: full access for that SID.
    descriptor = wintypes.LPVOID()
    if not advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
        f"D:P(A;;FA;;;{user_sid})", 1, ctypes.byref(descriptor), None
    ):
        fail()
    try:
        attributes = SECURITY_ATTRIBUTES(ctypes.sizeof(SECURITY_ATTRIBUTES), descriptor, False)
        GENERIC_WRITE, NO_SHARING, CREATE_NEW, FILE_ATTRIBUTE_NORMAL = 0x40000000, 0, 1, 0x80
        handle = kernel32.CreateFileW(
            path, GENERIC_WRITE, NO_SHARING, ctypes.byref(attributes), CREATE_NEW, FILE_ATTRIBUTE_NORMAL, None
        )
        if handle in (None, wintypes.HANDLE(-1).value):
            error = ctypes.get_last_error()
            if error == 80:  # ERROR_FILE_EXISTS
                raise FileExistsError(path)
            raise ctypes.WinError(error)
    finally:
        kernel32.LocalFree(descriptor)
    return msvcrt.open_osfhandle(handle, os.O_WRONLY)


def serve(db_path):
    env = os.environ
    reconcile_interval = max(1, int(env.get("WALLET_RECONCILE_INTERVAL_SECONDS", "3600")))
    server = make_server(
        db_path,
        host=env.get("HOST", "127.0.0.1"),
        port=int(env.get("PORT", "8000")),
        # Extra hostnames to serve, e.g. ALLOWED_HOSTS=wallet.example.com when deployed.
        allowed_hosts=env.get("ALLOWED_HOSTS", "").split(","),
        rate_per_minute=int(env.get("RATE_LIMIT_PER_MINUTE", "600")),
        burst=int(env.get("RATE_LIMIT_BURST", "100")),
        signups_per_hour=int(env.get("SIGNUPS_PER_HOUR", "20")),
        max_workers=int(env.get("MAX_WORKERS", "64")),
        max_per_ip=int(env.get("MAX_CONNECTIONS_PER_IP", "16")),
        deadline=int(env.get("CONNECTION_DEADLINE_SECONDS", "30")),
        # Reverse proxies whose X-Forwarded-For we believe, e.g. 10.0.0.0/8.
        trusted_proxies=env.get("TRUSTED_PROXIES", "").split(","),
        tls_cert=env.get("TLS_CERT_FILE"),
        tls_key=env.get("TLS_KEY_FILE"),
    )
    wallet = server.wallet

    admin_key = env.get("WALLET_ADMIN_KEY")
    if admin_key:
        try:
            wallet.set_env_admin_key(admin_key)
        except WalletError as error:
            raise SystemExit(f"cannot start: {error.message}")
    elif not wallet.has_admin():
        key_path = write_bootstrap_admin_key(wallet, db_path)
        print(f"Created an admin client. Its API key is in {key_path} (readable only by you).", flush=True)

    stop = threading.Event()
    threading.Thread(target=_purge_loop, args=(wallet, stop), daemon=True).start()
    threading.Thread(target=_reconcile_loop, args=(wallet, stop, reconcile_interval), daemon=True).start()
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
    revoke = commands.add_parser("revoke-client", help="disable a client's API key immediately")
    revoke.add_argument("client_id")
    backup = commands.add_parser("backup", help="write a consistent copy of the database")
    backup.add_argument("dest")
    args = parser.parse_args(argv)

    logging.basicConfig(level=logging.INFO, format="%(message)s", stream=sys.stderr)
    if args.command in (None, "serve"):
        serve(args.db)
    elif args.command == "create-client":
        client, key = Wallet(args.db).create_client(args.name, "admin" if args.admin else "user")
        print(json.dumps({"client": client, "api_key": key}, indent=2))
    elif args.command == "revoke-client":
        Wallet(args.db).revoke_client(args.client_id)
        print(f"revoked {args.client_id}")
    elif args.command == "backup":
        Wallet(args.db).backup(args.dest)
        print(f"backed up {args.db} to {args.dest}")


if __name__ == "__main__":
    main()
