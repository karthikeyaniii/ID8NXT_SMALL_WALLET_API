"""Wallet core: a double-entry ledger on SQLite.

Money is always an integer number of minor units (paise for INR).

Every money movement is a *transaction* made of *entries* that sum to zero:
a transfer is -amount on the sender and +amount on the receiver; a deposit is
-amount on a per-currency system account ("money that came from outside") and
+amount on the user's account. Each account's `balance` column is a cached
projection of its entries, updated in the same database transaction, and
`reconcile()` proves the two still agree.

Every write runs inside one `BEGIN IMMEDIATE` transaction, which takes SQLite's
write lock up front, so writes are serialized.

Authorization lives here, not in the HTTP layer, so every caller of this module
gets the same rules. Each operation takes the acting client (`actor`).
"""

import hashlib
import json
import re
import secrets
import sqlite3
import time
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone

MAX_AMOUNT = 10**12  # largest single deposit or transfer (1,000 crore rupees)
MAX_BALANCE = 10**15  # largest balance a user account may hold
IDEMPOTENCY_TTL_SECONDS = 24 * 60 * 60
DEFAULT_CURRENCY = "INR"
ROLES = ("user", "admin")

_CURRENCY = re.compile(r"[A-Z]{3}")
_ID = re.compile(r"[a-z]{3}_[0-9a-f]{32}")

# Ordered schema migrations. Each version's statements run in one transaction
# and are recorded in schema_migrations; a database is upgraded on open.
MIGRATIONS = {
    1: [
        """CREATE TABLE clients (
            id           TEXT    PRIMARY KEY,
            name         TEXT    NOT NULL,
            role         TEXT    NOT NULL CHECK (role IN ('user', 'admin')),
            api_key_hash TEXT    NOT NULL UNIQUE,
            created_at   INTEGER NOT NULL
        )""",
        f"""CREATE TABLE accounts (
            id         TEXT    PRIMARY KEY,
            kind       TEXT    NOT NULL CHECK (kind IN ('user', 'system')),
            owner_id   TEXT    REFERENCES clients(id),
            name       TEXT    NOT NULL DEFAULT '',
            currency   TEXT    NOT NULL,
            balance    INTEGER NOT NULL DEFAULT 0,
            created_at INTEGER NOT NULL,
            CHECK (kind = 'system' OR (balance >= 0 AND balance <= {MAX_BALANCE})),
            CHECK (kind = 'system' OR owner_id IS NOT NULL)
        )""",
        "CREATE INDEX accounts_owner ON accounts(owner_id)",
        """CREATE TABLE transactions (
            id          TEXT    PRIMARY KEY,
            kind        TEXT    NOT NULL CHECK (kind IN ('deposit', 'transfer', 'reversal')),
            amount      INTEGER NOT NULL CHECK (amount > 0),
            currency    TEXT    NOT NULL,
            reverses_id TEXT    UNIQUE REFERENCES transactions(id),
            client_id   TEXT    NOT NULL REFERENCES clients(id),
            request_id  TEXT,
            created_at  INTEGER NOT NULL
        )""",
        """CREATE TABLE entries (
            seq            INTEGER PRIMARY KEY AUTOINCREMENT,
            transaction_id TEXT    NOT NULL REFERENCES transactions(id),
            account_id     TEXT    NOT NULL REFERENCES accounts(id),
            amount         INTEGER NOT NULL CHECK (amount <> 0),
            balance_after  INTEGER NOT NULL
        )""",
        "CREATE INDEX entries_account ON entries(account_id, seq)",
        "CREATE INDEX entries_transaction ON entries(transaction_id)",
        """CREATE TABLE idempotency_keys (
            client_id    TEXT    NOT NULL REFERENCES clients(id),
            key          TEXT    NOT NULL,
            request_hash TEXT    NOT NULL,
            status       INTEGER NOT NULL,
            body         TEXT    NOT NULL,
            created_at   INTEGER NOT NULL,
            PRIMARY KEY (client_id, key)
        )""",
        "CREATE INDEX idempotency_created ON idempotency_keys(created_at)",
        """CREATE TABLE audit_log (
            seq        INTEGER PRIMARY KEY AUTOINCREMENT,
            at         INTEGER NOT NULL,
            client_id  TEXT    NOT NULL,
            request_id TEXT,
            action     TEXT    NOT NULL,
            status     INTEGER NOT NULL,
            request    TEXT    NOT NULL
        )""",
    ],
    2: [
        # Revoked keys stop authenticating immediately; rows are kept for history.
        "ALTER TABLE clients ADD COLUMN revoked_at INTEGER",
    ],
}

# The admin whose key comes from WALLET_ADMIN_KEY has a fixed id, so changing
# the variable replaces that admin's key instead of adding a second admin.
ENV_ADMIN_ID = "cli_" + "0" * 32


# --- errors ------------------------------------------------------------------


class WalletError(Exception):
    """An error with an HTTP status and a machine-readable code.

    `stored` says whether the outcome is saved against an idempotency key and
    written to the audit log. Bad input and permission errors are not stored;
    business outcomes such as "insufficient funds" are.
    """

    def __init__(self, status, code, message, stored=True):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message
        self.stored = stored

    def body(self):
        return {"error": {"code": self.code, "message": self.message}}


def invalid(message):
    return WalletError(400, "invalid_request", message, stored=False)


def forbidden(message):
    return WalletError(403, "forbidden", message, stored=False)


def not_found(kind, value):
    return WalletError(404, f"{kind}_not_found", f"{kind} {value} does not exist")


# --- small helpers -----------------------------------------------------------


def new_id(prefix):
    return f"{prefix}_{uuid.uuid4().hex}"


def hash_api_key(api_key):
    # API keys are 256-bit random tokens, so a fast hash is enough; a slow
    # password hash only matters for low-entropy secrets chosen by humans.
    return hashlib.sha256(api_key.encode()).hexdigest()


def iso(timestamp):
    return datetime.fromtimestamp(timestamp, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def system_account_id(currency):
    return f"sys_external_{currency.lower()}"


def _check_amount(amount):
    if type(amount) is not int:  # also rejects bool, a subclass of int
        raise invalid("amount must be an integer number of minor units (paise)")
    if amount <= 0:
        raise invalid("amount must be greater than zero")
    if amount > MAX_AMOUNT:
        raise invalid(f"amount must be at most {MAX_AMOUNT}")


def _check_id(value, field, prefix):
    if not isinstance(value, str) or not _ID.fullmatch(value) or not value.startswith(prefix + "_"):
        raise invalid(f"{field} must be an id like {prefix}_<32 hex characters>")


def _check_name(name, limit=200):
    if not isinstance(name, str) or len(name) > limit:
        raise invalid(f"name must be a string of at most {limit} characters")


def _require_admin(actor):
    if actor["role"] != "admin":
        raise forbidden("this operation needs an admin client")


def _account_body(row):
    return {
        "id": row["id"],
        "owner_id": row["owner_id"],
        "name": row["name"],
        "currency": row["currency"],
        "balance": row["balance"],
        "created_at": iso(row["created_at"]),
    }


class Wallet:
    def __init__(self, db_path, clock=time.time):
        self.db_path = db_path
        self.clock = clock
        conn = self._connect()
        try:
            # WAL lets reads proceed while a write is in progress.
            conn.execute("PRAGMA journal_mode = WAL")
            self._migrate(conn)
        finally:
            conn.close()

    # --- plumbing ------------------------------------------------------------

    def _now(self):
        return int(self.clock())

    def _connect(self):
        # One short-lived connection per operation keeps this safe to use from
        # many threads. `timeout` is how long to wait for the write lock.
        conn = sqlite3.connect(self.db_path, timeout=30, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        return conn

    @contextmanager
    def _transaction(self, mode="IMMEDIATE"):
        """IMMEDIATE takes the write lock; DEFERRED gives a consistent read snapshot."""
        conn = self._connect()
        try:
            conn.execute(f"BEGIN {mode}")
            try:
                yield conn
            except BaseException:
                conn.execute("ROLLBACK")
                raise
            conn.execute("COMMIT")
        finally:
            conn.close()

    def _migrate(self, conn):
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
        if "accounts" in tables and "schema_migrations" not in tables:
            raise RuntimeError(
                f"{self.db_path} was created by an older, unversioned build; "
                "move it aside and start again"
            )
        conn.execute(
            "CREATE TABLE IF NOT EXISTS schema_migrations "
            "(version INTEGER PRIMARY KEY, applied_at INTEGER NOT NULL)"
        )
        for version in sorted(MIGRATIONS):
            conn.execute("BEGIN IMMEDIATE")
            try:
                # Checked under the write lock, so two processes starting at
                # once can't both apply the same migration.
                done = conn.execute(
                    "SELECT 1 FROM schema_migrations WHERE version = ?", (version,)
                ).fetchone()
                if not done:
                    for statement in MIGRATIONS[version]:
                        conn.execute(statement)
                    conn.execute(
                        "INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)",
                        (version, self._now()),
                    )
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise

    def _run(self, actor, action, request, operation, idempotency_key=None, request_id=None):
        """Run `operation(conn)` in one transaction with idempotency and auditing.

        Returns (status, body, replayed) on success or on an idempotent replay.
        Raises WalletError when the operation is refused the first time.

        The key lookup, the money movement, the audit row and the saved
        response all commit together, so a crash can never leave money moved
        without the key recorded (or the other way round).
        """
        request_hash = hashlib.sha256(
            json.dumps({"action": action, **request}, sort_keys=True).encode()
        ).hexdigest()
        now = self._now()
        refused = None

        with self._transaction() as conn:
            if idempotency_key is not None:
                conn.execute(
                    "DELETE FROM idempotency_keys WHERE client_id = ? AND key = ? AND created_at <= ?",
                    (actor["id"], idempotency_key, now - IDEMPOTENCY_TTL_SECONDS),
                )
                saved = conn.execute(
                    "SELECT request_hash, status, body FROM idempotency_keys "
                    "WHERE client_id = ? AND key = ?",
                    (actor["id"], idempotency_key),
                ).fetchone()
                if saved is not None:
                    if saved["request_hash"] != request_hash:
                        raise WalletError(
                            422,
                            "idempotency_key_reused",
                            "this Idempotency-Key was already used for a different request",
                            stored=False,
                        )
                    return saved["status"], json.loads(saved["body"]), True

            # A savepoint means a refused operation leaves no partial writes,
            # while the audit row and stored idempotency outcome still commit.
            conn.execute("SAVEPOINT operation")
            try:
                status, body = operation(conn)
                conn.execute("RELEASE operation")
            except WalletError as error:
                conn.execute("ROLLBACK TO operation")
                conn.execute("RELEASE operation")
                if not error.stored:
                    raise
                refused = error
                status, body = error.status, error.body()

            conn.execute(
                "INSERT INTO audit_log (at, client_id, request_id, action, status, request) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (now, actor["id"], request_id, action, status, json.dumps(request, sort_keys=True)),
            )
            if idempotency_key is not None:
                conn.execute(
                    "INSERT INTO idempotency_keys "
                    "(client_id, key, request_hash, status, body, created_at) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    (actor["id"], idempotency_key, request_hash, status, json.dumps(body), now),
                )

        if refused is not None:
            raise refused
        return status, body, False

    def _post(self, conn, actor, kind, amount, currency, legs, request_id, reverses_id=None):
        """Write one balanced transaction. `legs` is [(account_id, signed amount)]."""
        if sum(delta for _, delta in legs) != 0:
            raise AssertionError("a transaction's entries must sum to zero")

        # Check every leg before writing anything.
        for account_id, delta in legs:
            row = conn.execute(
                "SELECT kind, balance, currency FROM accounts WHERE id = ?", (account_id,)
            ).fetchone()
            if row is None:
                raise not_found("account", account_id)
            if row["currency"] != currency:
                raise WalletError(
                    422, "currency_mismatch", f"account {account_id} holds {row['currency']}, not {currency}"
                )
            if row["kind"] == "user":
                if row["balance"] + delta < 0:
                    raise WalletError(
                        409, "insufficient_funds", f"account {account_id} does not have {-delta} available"
                    )
                if row["balance"] + delta > MAX_BALANCE:
                    raise WalletError(
                        422, "balance_limit_exceeded", f"account {account_id} would exceed {MAX_BALANCE}"
                    )

        transaction_id = new_id("txn")
        now = self._now()
        conn.execute(
            "INSERT INTO transactions "
            "(id, kind, amount, currency, reverses_id, client_id, request_id, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (transaction_id, kind, amount, currency, reverses_id, actor["id"], request_id, now),
        )
        balances = {}
        for account_id, delta in legs:
            balance = conn.execute(
                "UPDATE accounts SET balance = balance + ? WHERE id = ? RETURNING balance",
                (delta, account_id),
            ).fetchone()["balance"]
            conn.execute(
                "INSERT INTO entries (transaction_id, account_id, amount, balance_after) "
                "VALUES (?, ?, ?, ?)",
                (transaction_id, account_id, delta, balance),
            )
            balances[account_id] = balance
        return transaction_id, now, balances

    def _user_account(self, conn, actor, account_id, admin_may_access):
        """Load a user account the actor may act on, else 404 (never 403, so
        callers can't probe which account ids exist)."""
        row = conn.execute(
            "SELECT * FROM accounts WHERE id = ? AND kind = 'user'", (account_id,)
        ).fetchone()
        allowed = row is not None and (
            row["owner_id"] == actor["id"] or (admin_may_access and actor["role"] == "admin")
        )
        if not allowed:
            raise not_found("account", account_id)
        return row

    # --- clients -------------------------------------------------------------

    def create_client(self, name, role="user"):
        """Create an API client. Returns (client, api_key); the key is shown once."""
        _check_name(name, 100)
        if not name.strip():
            raise invalid("name must not be empty")
        if role not in ROLES:
            raise invalid(f"role must be one of {ROLES}")
        api_key = "wk_" + secrets.token_urlsafe(32)
        client = {"id": new_id("cli"), "name": name, "role": role}
        with self._transaction() as conn:
            conn.execute(
                "INSERT INTO clients (id, name, role, api_key_hash, created_at) VALUES (?, ?, ?, ?, ?)",
                (client["id"], name, role, hash_api_key(api_key), self._now()),
            )
        return client, api_key

    def set_env_admin_key(self, api_key):
        """Make `api_key` the key of the environment-managed admin.

        Upserts a fixed client id, so rotating WALLET_ADMIN_KEY revokes the
        previous key rather than leaving it valid alongside the new one.
        """
        if not isinstance(api_key, str) or len(api_key) < 32:
            raise invalid("an operator-supplied API key must be at least 32 characters")
        key_hash = hash_api_key(api_key)
        with self._transaction() as conn:
            current = conn.execute(
                "SELECT api_key_hash, revoked_at FROM clients WHERE id = ?", (ENV_ADMIN_ID,)
            ).fetchone()
            if current is not None and current["api_key_hash"] == key_hash:
                if current["revoked_at"] is not None:
                    # A restart must not quietly bring a revoked key back.
                    raise WalletError(
                        409, "key_revoked",
                        "WALLET_ADMIN_KEY was revoked; set a new key", stored=False,
                    )
                return self.authenticate(api_key)
            conn.execute(
                "INSERT INTO clients (id, name, role, api_key_hash, created_at) "
                "VALUES (?, 'admin (env)', 'admin', ?, ?) "
                "ON CONFLICT(id) DO UPDATE SET api_key_hash = excluded.api_key_hash, "
                "role = 'admin', revoked_at = NULL",
                (ENV_ADMIN_ID, key_hash, self._now()),
            )
            conn.execute(
                "INSERT INTO audit_log (at, client_id, request_id, action, status, request) "
                "VALUES (?, 'operator', NULL, ?, 200, ?)",
                (self._now(), "set_env_admin_key" if current is None else "rotate_env_admin_key",
                 json.dumps({"client_id": ENV_ADMIN_ID})),
            )
        return self.authenticate(api_key)

    def revoke_client(self, client_id):
        """Operator action (CLI): the client's key stops working at once."""
        with self._transaction() as conn:
            revoked = conn.execute(
                "UPDATE clients SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL",
                (self._now(), client_id),
            ).rowcount
            if not revoked:
                raise not_found("client", client_id)
            conn.execute(
                "INSERT INTO audit_log (at, client_id, request_id, action, status, request) "
                "VALUES (?, 'operator', NULL, 'revoke_client', 200, ?)",
                (self._now(), json.dumps({"client_id": client_id})),
            )

    def has_admin(self):
        conn = self._connect()
        try:
            return conn.execute(
                "SELECT 1 FROM clients WHERE role = 'admin' AND revoked_at IS NULL"
            ).fetchone() is not None
        finally:
            conn.close()

    def authenticate(self, api_key):
        """Return the client for an API key, or None."""
        if not isinstance(api_key, str) or not api_key:
            return None
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT id, name, role FROM clients WHERE api_key_hash = ? AND revoked_at IS NULL",
                (hash_api_key(api_key),),
            ).fetchone()
        finally:
            conn.close()
        return dict(row) if row else None

    # --- accounts ------------------------------------------------------------

    def create_account(self, actor, name="", currency=DEFAULT_CURRENCY, idempotency_key=None, request_id=None):
        _check_name(name)
        if not isinstance(currency, str) or not _CURRENCY.fullmatch(currency):
            raise invalid("currency must be a 3-letter ISO 4217 code such as INR")

        def operation(conn):
            account_id = new_id("acc")
            conn.execute(
                "INSERT INTO accounts (id, kind, owner_id, name, currency, created_at) "
                "VALUES (?, 'user', ?, ?, ?, ?)",
                (account_id, actor["id"], name, currency, self._now()),
            )
            row = conn.execute("SELECT * FROM accounts WHERE id = ?", (account_id,)).fetchone()
            return 201, _account_body(row)

        request = {"name": name, "currency": currency}
        return self._run(actor, "create_account", request, operation, idempotency_key, request_id)

    def get_account(self, actor, account_id):
        _check_id(account_id, "account_id", "acc")
        conn = self._connect()
        try:
            return _account_body(self._user_account(conn, actor, account_id, admin_may_access=True))
        finally:
            conn.close()

    def list_account_transactions(self, actor, account_id, limit=50, cursor=None):
        """Newest first. Pass the returned `next_cursor` back to get older entries."""
        _check_id(account_id, "account_id", "acc")
        if type(limit) is not int or not 1 <= limit <= 100:
            raise invalid("limit must be an integer from 1 to 100")
        if cursor is not None and (type(cursor) is not int or cursor <= 0):
            raise invalid("cursor must be a positive integer")

        with self._transaction("DEFERRED") as conn:
            self._user_account(conn, actor, account_id, admin_may_access=True)
            rows = conn.execute(
                """SELECT e.seq, e.amount, e.balance_after, t.id, t.kind, t.currency,
                          t.created_at, t.reverses_id,
                          (SELECT o.account_id FROM entries o
                            WHERE o.transaction_id = e.transaction_id AND o.seq != e.seq
                            LIMIT 1) AS counterparty
                     FROM entries e JOIN transactions t ON t.id = e.transaction_id
                    WHERE e.account_id = ? AND e.seq < ?
                    ORDER BY e.seq DESC LIMIT ?""",
                (account_id, cursor or 2**62, limit + 1),
            ).fetchall()

        items = [
            {
                "transaction_id": r["id"],
                "kind": r["kind"],
                "amount": r["amount"],  # signed: + money in, - money out
                "currency": r["currency"],
                "balance_after": r["balance_after"],
                "counterparty_account_id": r["counterparty"],
                "reverses_id": r["reverses_id"],
                "created_at": iso(r["created_at"]),
            }
            for r in rows[:limit]
        ]
        next_cursor = rows[limit - 1]["seq"] if len(rows) > limit else None
        return {"items": items, "next_cursor": next_cursor}

    # --- money movement ------------------------------------------------------

    def deposit(self, actor, account_id, amount, idempotency_key=None, request_id=None):
        """Credit money arriving from outside (e.g. a payment provider). Admin only."""
        _require_admin(actor)
        _check_id(account_id, "account_id", "acc")
        _check_amount(amount)

        def operation(conn):
            account = self._user_account(conn, actor, account_id, admin_may_access=True)
            currency = account["currency"]
            source = system_account_id(currency)
            conn.execute(
                "INSERT OR IGNORE INTO accounts (id, kind, name, currency, created_at) "
                "VALUES (?, 'system', ?, ?, ?)",
                (source, f"External funding ({currency})", currency, self._now()),
            )
            txn, created, balances = self._post(
                conn, actor, "deposit", amount, currency,
                [(source, -amount), (account_id, amount)], request_id,
            )
            return 201, {
                "id": txn,
                "kind": "deposit",
                "account_id": account_id,
                "amount": amount,
                "currency": currency,
                "balance": balances[account_id],
                "created_at": iso(created),
            }

        request = {"account_id": account_id, "amount": amount}
        return self._run(actor, "deposit", request, operation, idempotency_key, request_id)

    def transfer(self, actor, from_account_id, to_account_id, amount, idempotency_key=None, request_id=None):
        """Move money out of an account the actor owns into any user account."""
        _check_id(from_account_id, "from_account_id", "acc")
        _check_id(to_account_id, "to_account_id", "acc")
        _check_amount(amount)
        if from_account_id == to_account_id:
            raise invalid("cannot transfer to the same account")

        def operation(conn):
            # Only the owner may spend from an account, admins included:
            # support staff undo mistakes with reversals, not by moving money.
            source = self._user_account(conn, actor, from_account_id, admin_may_access=False)
            target = conn.execute(
                "SELECT 1 FROM accounts WHERE id = ? AND kind = 'user'", (to_account_id,)
            ).fetchone()
            if target is None:
                raise not_found("account", to_account_id)
            txn, created, balances = self._post(
                conn, actor, "transfer", amount, source["currency"],
                [(from_account_id, -amount), (to_account_id, amount)], request_id,
            )
            return 201, {
                "id": txn,
                "kind": "transfer",
                "from_account_id": from_account_id,
                "to_account_id": to_account_id,
                "amount": amount,
                "currency": source["currency"],
                "from_balance": balances[from_account_id],
                "created_at": iso(created),
            }

        request = {"from_account_id": from_account_id, "to_account_id": to_account_id, "amount": amount}
        return self._run(actor, "transfer", request, operation, idempotency_key, request_id)

    def reverse(self, actor, transaction_id, idempotency_key=None, request_id=None):
        """Undo a deposit or transfer by posting its exact opposite. Admin only.

        Refused if the money has already been spent (the reversal would take an
        account below zero), if it was already reversed, or if it is itself a
        reversal.
        """
        _require_admin(actor)
        _check_id(transaction_id, "transaction_id", "txn")

        def operation(conn):
            original = conn.execute(
                "SELECT * FROM transactions WHERE id = ?", (transaction_id,)
            ).fetchone()
            if original is None:
                raise not_found("transaction", transaction_id)
            if original["kind"] == "reversal":
                raise WalletError(422, "cannot_reverse", "a reversal cannot itself be reversed")
            if conn.execute(
                "SELECT 1 FROM transactions WHERE reverses_id = ?", (transaction_id,)
            ).fetchone():
                raise WalletError(409, "already_reversed", f"transaction {transaction_id} was already reversed")
            legs = [
                (r["account_id"], -r["amount"])
                for r in conn.execute(
                    "SELECT account_id, amount FROM entries WHERE transaction_id = ? ORDER BY seq",
                    (transaction_id,),
                )
            ]
            txn, _, _ = self._post(
                conn, actor, "reversal", original["amount"], original["currency"],
                legs, request_id, reverses_id=transaction_id,
            )
            return 201, self._transaction_body(conn, txn)

        return self._run(actor, "reverse", {"transaction_id": transaction_id}, operation, idempotency_key, request_id)

    def get_transaction(self, actor, transaction_id):
        """Visible to admins and to owners of any account it touched."""
        _check_id(transaction_id, "transaction_id", "txn")
        with self._transaction("DEFERRED") as conn:
            if actor["role"] != "admin":
                visible = conn.execute(
                    "SELECT 1 FROM entries e JOIN accounts a ON a.id = e.account_id "
                    "WHERE e.transaction_id = ? AND a.owner_id = ?",
                    (transaction_id, actor["id"]),
                ).fetchone()
                if not visible:
                    raise not_found("transaction", transaction_id)
            body = self._transaction_body(conn, transaction_id)
        if body is None:
            raise not_found("transaction", transaction_id)
        return body

    def _transaction_body(self, conn, transaction_id):
        row = conn.execute("SELECT * FROM transactions WHERE id = ?", (transaction_id,)).fetchone()
        if row is None:
            return None
        reversed_by = conn.execute(
            "SELECT id FROM transactions WHERE reverses_id = ?", (transaction_id,)
        ).fetchone()
        entries = conn.execute(
            "SELECT account_id, amount FROM entries WHERE transaction_id = ? ORDER BY seq",
            (transaction_id,),
        ).fetchall()
        return {
            "id": row["id"],
            "kind": row["kind"],
            "amount": row["amount"],
            "currency": row["currency"],
            "reverses_id": row["reverses_id"],
            "reversed_by": reversed_by["id"] if reversed_by else None,
            "entries": [{"account_id": e["account_id"], "amount": e["amount"]} for e in entries],
            "created_at": iso(row["created_at"]),
        }

    # --- operations ----------------------------------------------------------

    def reconcile(self, actor):
        """Check the ledger's invariants from one consistent snapshot. Admin only."""
        _require_admin(actor)
        return self._reconcile_invariants()

    def _reconcile_invariants(self):
        """Internal reconciliation entry point for trusted maintenance tasks."""
        with self._transaction("DEFERRED") as conn:
            mismatched = conn.execute(
                """SELECT a.id, a.balance, COALESCE(SUM(e.amount), 0) AS entries_total
                     FROM accounts a LEFT JOIN entries e ON e.account_id = a.id
                    GROUP BY a.id HAVING a.balance != COALESCE(SUM(e.amount), 0)"""
            ).fetchall()
            unbalanced = conn.execute(
                "SELECT transaction_id, SUM(amount) AS total FROM entries "
                "GROUP BY transaction_id HAVING SUM(amount) != 0"
            ).fetchall()
            totals = conn.execute(
                "SELECT currency, SUM(balance) AS total FROM accounts GROUP BY currency"
            ).fetchall()
            counts = conn.execute(
                "SELECT (SELECT COUNT(*) FROM accounts WHERE kind = 'user') AS accounts, "
                "(SELECT COUNT(*) FROM transactions) AS transactions"
            ).fetchone()
        currency_totals = {r["currency"]: r["total"] for r in totals}
        return {
            "ok": not mismatched and not unbalanced and all(v == 0 for v in currency_totals.values()),
            "accounts": counts["accounts"],
            "transactions": counts["transactions"],
            "currency_totals": currency_totals,  # each must be 0 in double entry
            "accounts_not_matching_entries": [dict(r) for r in mismatched],
            "transactions_not_summing_to_zero": [dict(r) for r in unbalanced],
        }

    def purge_expired_idempotency_keys(self):
        cutoff = self._now() - IDEMPOTENCY_TTL_SECONDS
        with self._transaction() as conn:
            return conn.execute(
                "DELETE FROM idempotency_keys WHERE created_at <= ?", (cutoff,)
            ).rowcount

    def backup(self, dest_path):
        """Consistent online copy of the database, safe while the server runs."""
        source = self._connect()
        dest = sqlite3.connect(dest_path)
        try:
            source.backup(dest)
        finally:
            dest.close()
            source.close()
