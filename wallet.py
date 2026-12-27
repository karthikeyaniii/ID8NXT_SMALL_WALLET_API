"""Wallet core: accounts, deposits and transfers on SQLite.

All money is an integer number of paise. Every write runs inside one
`BEGIN IMMEDIATE` transaction, which takes SQLite's write lock up front, so
writes are serialized and a transfer can never interleave with another one.
"""

import hashlib
import json
import sqlite3
from contextlib import contextmanager

# Upper bound for a single deposit or transfer (10^12 paise = 1,000 crore rupees).
# Keeps balances far away from SQLite's 64-bit integer limit.
MAX_AMOUNT = 10**12

SCHEMA = """
CREATE TABLE IF NOT EXISTS accounts (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    name       TEXT    NOT NULL DEFAULT '',
    balance    INTEGER NOT NULL DEFAULT 0 CHECK (balance >= 0),
    created_at TEXT    NOT NULL DEFAULT (datetime('now'))
);

-- Append-only record of every money movement. A deposit has no source account.
CREATE TABLE IF NOT EXISTS ledger (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    kind            TEXT    NOT NULL CHECK (kind IN ('deposit', 'transfer')),
    from_account_id INTEGER REFERENCES accounts(id),
    to_account_id   INTEGER NOT NULL REFERENCES accounts(id),
    amount          INTEGER NOT NULL CHECK (amount > 0),
    created_at      TEXT    NOT NULL DEFAULT (datetime('now'))
);

-- Stored outcome of each request sent with an Idempotency-Key.
CREATE TABLE IF NOT EXISTS idempotency_keys (
    key          TEXT    PRIMARY KEY,
    request_hash TEXT    NOT NULL,
    status       INTEGER NOT NULL,
    body         TEXT    NOT NULL,
    created_at   TEXT    NOT NULL DEFAULT (datetime('now'))
);
"""


class WalletError(Exception):
    """An error with an HTTP status and a machine-readable code.

    `stored` says whether the outcome is saved against an idempotency key.
    Bad input is not stored (the caller can fix it and retry with the same
    key); business outcomes such as "insufficient funds" are.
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


def not_found(account_id):
    return WalletError(404, "account_not_found", f"account {account_id} does not exist")


def _check_amount(amount):
    # `bool` is a subclass of `int` in Python, so exclude it explicitly.
    if type(amount) is not int:
        raise invalid("amount must be an integer number of paise")
    if amount <= 0:
        raise invalid("amount must be greater than zero")
    if amount > MAX_AMOUNT:
        raise invalid(f"amount must be at most {MAX_AMOUNT} paise")


def _check_account_id(value, field):
    if type(value) is not int or value <= 0:
        raise invalid(f"{field} must be a positive integer")


def _account_body(row):
    return {"id": row["id"], "name": row["name"], "balance": row["balance"]}


class Wallet:
    def __init__(self, db_path):
        self.db_path = db_path
        conn = self._connect()
        try:
            # WAL lets balance reads proceed while a write is in progress.
            conn.execute("PRAGMA journal_mode = WAL")
            conn.executescript(SCHEMA)
        finally:
            conn.close()

    # --- plumbing -----------------------------------------------------------

    def _connect(self):
        # One short-lived connection per operation keeps this safe to use from
        # many threads. `timeout` is how long to wait for the write lock.
        conn = sqlite3.connect(self.db_path, timeout=30, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        return conn

    @contextmanager
    def _transaction(self):
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            try:
                yield conn
            except BaseException:
                conn.execute("ROLLBACK")
                raise
            conn.execute("COMMIT")
        finally:
            conn.close()

    def _run(self, idempotency_key, request, operation):
        """Run `operation(conn)` in one transaction, honouring an idempotency key.

        Returns (status, body, replayed). The key lookup, the money movement
        and the saved response commit together, so a crash can never leave
        money moved without the key recorded (or the other way round).
        """
        request_hash = hashlib.sha256(
            json.dumps(request, sort_keys=True).encode()
        ).hexdigest()

        with self._transaction() as conn:
            if idempotency_key is not None:
                saved = conn.execute(
                    "SELECT request_hash, status, body FROM idempotency_keys WHERE key = ?",
                    (idempotency_key,),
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

            # A savepoint means a refused operation leaves no partial writes
            # behind, even though we still commit the stored idempotency outcome.
            conn.execute("SAVEPOINT operation")
            try:
                status, body = operation(conn)
                conn.execute("RELEASE operation")
            except WalletError as error:
                conn.execute("ROLLBACK TO operation")
                conn.execute("RELEASE operation")
                if not error.stored or idempotency_key is None:
                    raise
                status, body = error.status, error.body()

            if idempotency_key is not None:
                conn.execute(
                    "INSERT INTO idempotency_keys (key, request_hash, status, body) "
                    "VALUES (?, ?, ?, ?)",
                    (idempotency_key, request_hash, status, json.dumps(body)),
                )
            return status, body, False

    # --- operations ---------------------------------------------------------

    def create_account(self, name="", idempotency_key=None):
        if not isinstance(name, str) or len(name) > 200:
            raise invalid("name must be a string of at most 200 characters")

        def operation(conn):
            cursor = conn.execute("INSERT INTO accounts (name) VALUES (?)", (name,))
            row = conn.execute(
                "SELECT * FROM accounts WHERE id = ?", (cursor.lastrowid,)
            ).fetchone()
            return 201, _account_body(row)

        return self._run(idempotency_key, {"op": "create_account", "name": name}, operation)

    def get_account(self, account_id):
        conn = self._connect()
        try:
            row = conn.execute("SELECT * FROM accounts WHERE id = ?", (account_id,)).fetchone()
        finally:
            conn.close()
        if row is None:
            raise not_found(account_id)
        return _account_body(row)

    def deposit(self, account_id, amount, idempotency_key=None):
        _check_account_id(account_id, "account_id")
        _check_amount(amount)

        def operation(conn):
            cursor = conn.execute(
                "UPDATE accounts SET balance = balance + ? WHERE id = ?", (amount, account_id)
            )
            if cursor.rowcount == 0:
                raise not_found(account_id)
            entry = conn.execute(
                "INSERT INTO ledger (kind, to_account_id, amount) VALUES ('deposit', ?, ?)",
                (account_id, amount),
            ).lastrowid
            balance = conn.execute(
                "SELECT balance FROM accounts WHERE id = ?", (account_id,)
            ).fetchone()["balance"]
            return 201, {
                "id": entry,
                "account_id": account_id,
                "amount": amount,
                "balance": balance,
            }

        request = {"op": "deposit", "account_id": account_id, "amount": amount}
        return self._run(idempotency_key, request, operation)

    def transfer(self, from_account_id, to_account_id, amount, idempotency_key=None):
        _check_account_id(from_account_id, "from_account_id")
        _check_account_id(to_account_id, "to_account_id")
        _check_amount(amount)
        if from_account_id == to_account_id:
            raise invalid("cannot transfer to the same account")

        def operation(conn):
            for account_id in (from_account_id, to_account_id):
                if conn.execute("SELECT 1 FROM accounts WHERE id = ?", (account_id,)).fetchone() is None:
                    raise not_found(account_id)

            # Debit only if the money is there. The write lock already
            # serializes transfers; this condition (and the CHECK constraint on
            # the table) make "no negative balance" hold even if that changed.
            debit = conn.execute(
                "UPDATE accounts SET balance = balance - ? WHERE id = ? AND balance >= ?",
                (amount, from_account_id, amount),
            )
            if debit.rowcount == 0:
                raise WalletError(
                    409,
                    "insufficient_funds",
                    f"account {from_account_id} does not have {amount} paise",
                )
            conn.execute(
                "UPDATE accounts SET balance = balance + ? WHERE id = ?",
                (amount, to_account_id),
            )
            entry = conn.execute(
                "INSERT INTO ledger (kind, from_account_id, to_account_id, amount) "
                "VALUES ('transfer', ?, ?, ?)",
                (from_account_id, to_account_id, amount),
            ).lastrowid
            return 201, {
                "id": entry,
                "from_account_id": from_account_id,
                "to_account_id": to_account_id,
                "amount": amount,
            }

        request = {
            "op": "transfer",
            "from_account_id": from_account_id,
            "to_account_id": to_account_id,
            "amount": amount,
        }
        return self._run(idempotency_key, request, operation)
