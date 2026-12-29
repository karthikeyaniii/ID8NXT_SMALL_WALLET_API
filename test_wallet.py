"""Run with:  python -m unittest -v"""

import http.client
import json
import os
import random
import shutil
import socket
import sqlite3
import ssl
import subprocess
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request

from server import RateLimiter, _reconcile_loop, client_ip, make_server, parse_networks, write_bootstrap_admin_key
from wallet import IDEMPOTENCY_TTL_SECONDS, MAX_BALANCE, Wallet, WalletError


class FakeClock:
    def __init__(self, now=1_800_000_000):
        self.now = now

    def __call__(self):
        return self.now


class WalletTestCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.db_path = os.path.join(self._tmp.name, "wallet.db")
        self.clock = FakeClock()
        self.wallet = Wallet(self.db_path, clock=self.clock)
        self.admin, _ = self.wallet.create_client("ops", "admin")
        self.alice, _ = self.wallet.create_client("alice")
        self.bob, _ = self.wallet.create_client("bob")

    def tearDown(self):
        self._tmp.cleanup()

    def new_account(self, owner=None, balance=0, currency="INR"):
        _, account, _ = self.wallet.create_account(owner or self.alice, currency=currency)
        if balance:
            self.wallet.deposit(self.admin, account["id"], balance)
        return account["id"]

    def balance(self, account_id):
        return self.wallet.get_account(self.admin, account_id)["balance"]

    def assertRefused(self, status, code, call):
        with self.assertRaises(WalletError) as caught:
            call()
        self.assertEqual((caught.exception.status, caught.exception.code), (status, code))

    def assertLedgerBalanced(self):
        report = self.wallet.reconcile(self.admin)
        self.assertTrue(report["ok"], report)


class CoreTests(WalletTestCase):
    def test_transfer_that_works(self):
        a, b = self.new_account(balance=1000), self.new_account(self.bob)

        status, transfer, _ = self.wallet.transfer(self.alice, a, b, 400)

        self.assertEqual(status, 201)
        self.assertEqual((transfer["amount"], transfer["from_balance"]), (400, 600))
        self.assertEqual(self.balance(a), 600)
        self.assertEqual(self.balance(b), 400)
        self.assertLedgerBalanced()

    def test_transfer_refused_when_it_would_go_below_zero(self):
        a, b = self.new_account(balance=100), self.new_account(self.bob, balance=50)

        self.assertRefused(409, "insufficient_funds", lambda: self.wallet.transfer(self.alice, a, b, 101))

        self.assertEqual(self.balance(a), 100)  # nothing moved
        self.assertEqual(self.balance(b), 50)
        self.assertLedgerBalanced()

    def test_transfer_of_exact_balance_is_allowed(self):
        a, b = self.new_account(balance=100), self.new_account()
        self.wallet.transfer(self.alice, a, b, 100)
        self.assertEqual((self.balance(a), self.balance(b)), (0, 100))

    def test_bad_input_is_rejected(self):
        a, b = self.new_account(balance=100), self.new_account()
        for amount in (0, -5, 1.5, "10", None, True, 10**13):
            with self.subTest(amount=amount):
                self.assertRefused(400, "invalid_request", lambda: self.wallet.transfer(self.alice, a, b, amount))
                self.assertRefused(400, "invalid_request", lambda: self.wallet.deposit(self.admin, a, amount))
        for bad_id in (1, "1", "acc_xyz", "txn_" + "0" * 32, None):
            with self.subTest(account_id=bad_id):
                self.assertRefused(400, "invalid_request", lambda: self.wallet.transfer(self.alice, a, bad_id, 1))
        self.assertRefused(400, "invalid_request", lambda: self.wallet.transfer(self.alice, a, a, 10))
        self.assertRefused(400, "invalid_request", lambda: self.wallet.create_account(self.alice, currency="rupees"))
        self.assertEqual(self.balance(a), 100)

    def test_unknown_account_is_404(self):
        a = self.new_account(balance=100)
        missing = "acc_" + "0" * 32
        self.assertRefused(404, "account_not_found", lambda: self.wallet.get_account(self.alice, missing))
        self.assertRefused(404, "account_not_found", lambda: self.wallet.deposit(self.admin, missing, 10))
        self.assertRefused(404, "account_not_found", lambda: self.wallet.transfer(self.alice, a, missing, 10))
        self.assertRefused(404, "account_not_found", lambda: self.wallet.transfer(self.alice, missing, a, 10))
        self.assertEqual(self.balance(a), 100)

    def test_account_ids_are_unguessable(self):
        ids = {self.new_account() for _ in range(5)}
        self.assertEqual(len(ids), 5)
        for account_id in ids:
            self.assertRegex(account_id, r"^acc_[0-9a-f]{32}$")

    def test_balance_limit(self):
        a = self.new_account()
        # Reaching the limit honestly takes 1,000 maximum deposits, so set the
        # balance just under it directly.
        conn = sqlite3.connect(self.db_path)
        conn.execute("UPDATE accounts SET balance = ? WHERE id = ?", (MAX_BALANCE - 5, a))
        conn.commit()
        conn.close()
        self.assertRefused(422, "balance_limit_exceeded", lambda: self.wallet.deposit(self.admin, a, 6))
        self.wallet.deposit(self.admin, a, 5)
        self.assertEqual(self.balance(a), MAX_BALANCE)


class AuthorizationTests(WalletTestCase):
    def test_only_the_owner_can_read_an_account(self):
        a = self.new_account(self.alice, balance=100)
        self.assertEqual(self.wallet.get_account(self.alice, a)["balance"], 100)
        self.assertEqual(self.wallet.get_account(self.admin, a)["balance"], 100)  # support can look
        # Someone else gets 404, not 403, so they can't learn the account exists.
        self.assertRefused(404, "account_not_found", lambda: self.wallet.get_account(self.bob, a))
        self.assertRefused(404, "account_not_found", lambda: self.wallet.list_account_transactions(self.bob, a))

    def test_only_the_owner_can_spend_from_an_account(self):
        a, b = self.new_account(self.alice, balance=100), self.new_account(self.bob)
        self.assertRefused(404, "account_not_found", lambda: self.wallet.transfer(self.bob, a, b, 50))
        self.assertRefused(404, "account_not_found", lambda: self.wallet.transfer(self.admin, a, b, 50))
        self.assertEqual(self.balance(a), 100)

    def test_only_admins_can_deposit_or_reverse(self):
        a = self.new_account(balance=100)
        self.assertRefused(403, "forbidden", lambda: self.wallet.deposit(self.alice, a, 1_000_000))
        _, txn, _ = self.wallet.deposit(self.admin, a, 10)
        self.assertRefused(403, "forbidden", lambda: self.wallet.reverse(self.alice, txn["id"]))
        self.assertRefused(403, "forbidden", lambda: self.wallet.reconcile(self.alice))
        self.assertEqual(self.balance(a), 110)

    def test_transaction_visible_only_to_parties(self):
        a, b = self.new_account(self.alice, balance=100), self.new_account(self.bob)
        carol, _ = self.wallet.create_client("carol")
        _, txn, _ = self.wallet.transfer(self.alice, a, b, 30)
        for viewer in (self.alice, self.bob, self.admin):
            self.assertEqual(self.wallet.get_transaction(viewer, txn["id"])["amount"], 30)
        self.assertRefused(404, "transaction_not_found", lambda: self.wallet.get_transaction(carol, txn["id"]))

    def test_api_keys(self):
        client, key = self.wallet.create_client("dave")
        self.assertEqual(self.wallet.authenticate(key)["id"], client["id"])
        self.assertIsNone(self.wallet.authenticate(key + "x"))
        self.assertIsNone(self.wallet.authenticate(""))
        conn = sqlite3.connect(self.db_path)
        stored = [r[0] for r in conn.execute("SELECT api_key_hash FROM clients")]
        conn.close()
        self.assertNotIn(key, stored)  # only a hash is kept

    def test_revoked_keys_stop_working(self):
        client, key = self.wallet.create_client("mallory")
        self.wallet.revoke_client(client["id"])
        self.assertIsNone(self.wallet.authenticate(key))
        self.assertRefused(404, "client_not_found", lambda: self.wallet.revoke_client(client["id"]))

        self.wallet.revoke_client(self.admin["id"])
        self.assertFalse(self.wallet.has_admin())  # server start will bootstrap a new one

    def test_rotating_the_env_admin_key_replaces_the_old_one(self):
        old, new = "a" * 40, "b" * 40
        first = self.wallet.set_env_admin_key(old)
        second = self.wallet.set_env_admin_key(new)
        self.assertEqual(first["id"], second["id"])  # same admin, new key
        self.assertIsNone(self.wallet.authenticate(old))
        self.assertEqual(self.wallet.authenticate(new)["role"], "admin")
        self.assertRefused(400, "invalid_request", lambda: self.wallet.set_env_admin_key("short"))

    def test_restart_does_not_revive_a_revoked_env_admin_key(self):
        key = "c" * 40
        admin = self.wallet.set_env_admin_key(key)
        self.wallet.set_env_admin_key(key)  # an ordinary restart: no change
        self.wallet.revoke_client(admin["id"])
        self.assertRefused(409, "key_revoked", lambda: self.wallet.set_env_admin_key(key))
        self.assertIsNone(self.wallet.authenticate(key))
        self.assertEqual(self.wallet.set_env_admin_key("d" * 40)["id"], admin["id"])  # a new key works


class LedgerTests(WalletTestCase):
    def test_every_transaction_is_balanced_double_entry(self):
        a, b = self.new_account(balance=1000), self.new_account(self.bob, balance=500)
        self.wallet.transfer(self.alice, a, b, 250)
        _, txn, _ = self.wallet.transfer(self.bob, b, a, 100)
        self.wallet.reverse(self.admin, txn["id"])

        report = self.wallet.reconcile(self.admin)
        self.assertTrue(report["ok"], report)
        self.assertEqual(report["currency_totals"], {"INR": 0})
        # The system account holds minus everything deposited from outside.
        self.assertEqual(self.wallet.get_transaction(self.admin, txn["id"])["entries"],
                         [{"account_id": b, "amount": -100}, {"account_id": a, "amount": 100}])
        conn = sqlite3.connect(self.db_path)
        external = conn.execute("SELECT balance FROM accounts WHERE id = 'sys_external_inr'").fetchone()[0]
        conn.close()
        self.assertEqual(external, -1500)

    def test_reconcile_detects_tampering(self):
        a = self.new_account(balance=100)
        conn = sqlite3.connect(self.db_path)
        conn.execute("UPDATE accounts SET balance = 1000000 WHERE id = ?", (a,))
        conn.commit()
        conn.close()
        report = self.wallet.reconcile(self.admin)
        self.assertFalse(report["ok"])
        self.assertEqual(report["accounts_not_matching_entries"][0]["id"], a)

    def test_currencies_do_not_mix(self):
        inr, usd = self.new_account(balance=100), self.new_account(self.bob, currency="USD", balance=100)
        self.assertRefused(422, "currency_mismatch", lambda: self.wallet.transfer(self.alice, inr, usd, 10))
        report = self.wallet.reconcile(self.admin)
        self.assertEqual(report["currency_totals"], {"INR": 0, "USD": 0})

    def test_history_is_paginated_newest_first(self):
        a, b = self.new_account(balance=1000), self.new_account(self.bob)
        for amount in range(1, 8):
            self.wallet.transfer(self.alice, a, b, amount)

        seen, cursor = [], None
        while True:
            page = self.wallet.list_account_transactions(self.alice, a, limit=3, cursor=cursor)
            seen += page["items"]
            cursor = page["next_cursor"]
            if cursor is None:
                break
        self.assertEqual([i["amount"] for i in seen], [-7, -6, -5, -4, -3, -2, -1, 1000])
        self.assertEqual(seen[0]["balance_after"], 1000 - sum(range(1, 8)))
        self.assertEqual(seen[0]["counterparty_account_id"], b)
        self.assertEqual(seen[-1]["kind"], "deposit")


class ReversalTests(WalletTestCase):
    def test_reversal_puts_the_money_back(self):
        a, b = self.new_account(balance=1000), self.new_account(self.bob)
        _, txn, _ = self.wallet.transfer(self.alice, a, b, 300)

        status, reversal, _ = self.wallet.reverse(self.admin, txn["id"])

        self.assertEqual((status, reversal["kind"], reversal["reverses_id"]), (201, "reversal", txn["id"]))
        self.assertEqual((self.balance(a), self.balance(b)), (1000, 0))
        self.assertEqual(self.wallet.get_transaction(self.admin, txn["id"])["reversed_by"], reversal["id"])
        self.assertLedgerBalanced()

    def test_cannot_reverse_twice_or_reverse_a_reversal(self):
        a, b = self.new_account(balance=1000), self.new_account(self.bob)
        _, txn, _ = self.wallet.transfer(self.alice, a, b, 300)
        _, reversal, _ = self.wallet.reverse(self.admin, txn["id"])
        self.assertRefused(409, "already_reversed", lambda: self.wallet.reverse(self.admin, txn["id"]))
        self.assertRefused(422, "cannot_reverse", lambda: self.wallet.reverse(self.admin, reversal["id"]))
        self.assertEqual((self.balance(a), self.balance(b)), (1000, 0))

    def test_cannot_reverse_money_already_spent(self):
        a, b, c = self.new_account(balance=1000), self.new_account(self.bob), self.new_account(self.bob)
        _, txn, _ = self.wallet.transfer(self.alice, a, b, 300)
        self.wallet.transfer(self.bob, b, c, 250)  # b now holds only 50
        self.assertRefused(409, "insufficient_funds", lambda: self.wallet.reverse(self.admin, txn["id"]))
        self.assertEqual(self.balance(b), 50)
        self.assertLedgerBalanced()

    def test_deposit_can_be_reversed(self):
        a = self.new_account()
        _, dep, _ = self.wallet.deposit(self.admin, a, 500)
        self.wallet.reverse(self.admin, dep["id"])
        self.assertEqual(self.balance(a), 0)
        self.assertLedgerBalanced()


class IdempotencyTests(WalletTestCase):
    def test_repeated_deposit_applies_once(self):
        a = self.new_account()
        first = self.wallet.deposit(self.admin, a, 500, idempotency_key="dep-1")
        second = self.wallet.deposit(self.admin, a, 500, idempotency_key="dep-1")

        self.assertEqual(self.balance(a), 500)
        self.assertEqual(first[:2], second[:2])  # same status and body
        self.assertEqual((first[2], second[2]), (False, True))  # second flagged as a replay

    def test_repeated_transfer_applies_once(self):
        a, b = self.new_account(balance=1000), self.new_account()
        for _ in range(3):
            self.wallet.transfer(self.alice, a, b, 300, idempotency_key="t-1")
        self.assertEqual((self.balance(a), self.balance(b)), (700, 300))

    def test_same_key_for_a_different_request_is_rejected(self):
        a, b = self.new_account(balance=1000), self.new_account()
        self.wallet.transfer(self.alice, a, b, 300, idempotency_key="t-1")
        self.assertRefused(422, "idempotency_key_reused",
                           lambda: self.wallet.transfer(self.alice, a, b, 301, idempotency_key="t-1"))
        self.assertEqual(self.balance(a), 700)

    def test_keys_are_scoped_to_the_client(self):
        a, b = self.new_account(self.alice, balance=100), self.new_account(self.bob, balance=100)
        self.wallet.transfer(self.alice, a, b, 10, idempotency_key="shared")
        # Bob using the same key is a different request, not a replay of Alice's.
        _, _, replayed = self.wallet.transfer(self.bob, b, a, 20, idempotency_key="shared")
        self.assertFalse(replayed)
        self.assertEqual((self.balance(a), self.balance(b)), (110, 90))

    def test_refused_transfer_is_replayed_as_refused(self):
        a, b = self.new_account(balance=100), self.new_account()
        self.assertRefused(409, "insufficient_funds",
                           lambda: self.wallet.transfer(self.alice, a, b, 500, idempotency_key="t-2"))

        # Even after money arrives, the same key returns the same answer.
        self.wallet.deposit(self.admin, a, 1000)
        status, body, replayed = self.wallet.transfer(self.alice, a, b, 500, idempotency_key="t-2")
        self.assertEqual((status, body["error"]["code"], replayed), (409, "insufficient_funds", True))
        self.assertEqual(self.balance(b), 0)

    def test_keys_expire_after_the_ttl(self):
        a, b = self.new_account(balance=1000), self.new_account()
        self.wallet.transfer(self.alice, a, b, 100, idempotency_key="old")
        self.clock.now += IDEMPOTENCY_TTL_SECONDS - 1
        self.assertTrue(self.wallet.transfer(self.alice, a, b, 100, idempotency_key="old")[2])
        self.clock.now += 1
        self.assertFalse(self.wallet.transfer(self.alice, a, b, 100, idempotency_key="old")[2])
        self.assertEqual(self.balance(b), 200)

        self.wallet.transfer(self.alice, a, b, 1, idempotency_key="other")
        self.clock.now += IDEMPOTENCY_TTL_SECONDS
        self.assertEqual(self.wallet.purge_expired_idempotency_keys(), 2)

    def test_concurrent_duplicates_apply_once(self):
        a, b = self.new_account(balance=1000), self.new_account()
        start = threading.Barrier(20)

        def send():
            start.wait()
            self.wallet.transfer(self.alice, a, b, 100, idempotency_key="same")

        run_threads(send, 20)
        self.assertEqual(self.balance(b), 100)


class AuditTests(WalletTestCase):
    def test_writes_and_refusals_are_audited(self):
        a, b = self.new_account(balance=100), self.new_account()
        self.wallet.transfer(self.alice, a, b, 50, request_id="req-ok")
        with self.assertRaises(WalletError):
            self.wallet.transfer(self.alice, a, b, 500, request_id="req-refused")

        conn = sqlite3.connect(self.db_path)
        rows = conn.execute(
            "SELECT client_id, action, status FROM audit_log WHERE request_id LIKE 'req-%' ORDER BY seq"
        ).fetchall()
        conn.close()
        self.assertEqual(rows, [(self.alice["id"], "transfer", 201), (self.alice["id"], "transfer", 409)])


class ConcurrencyTests(WalletTestCase):
    def test_random_concurrent_transfers_conserve_money(self):
        owners = [self.alice, self.bob]
        accounts = [(owners[i % 2], self.new_account(owners[i % 2], balance=10_000)) for i in range(10)]
        total_before = sum(self.balance(a) for _, a in accounts)
        start = threading.Barrier(16)
        refused = []

        def worker():
            rng = random.Random()
            start.wait()
            for _ in range(100):
                (owner, src), (_, dst) = rng.sample(accounts, 2)
                try:
                    self.wallet.transfer(owner, src, dst, rng.randint(1, 5_000))
                except WalletError as error:
                    self.assertEqual(error.code, "insufficient_funds")
                    refused.append(error)

        run_threads(worker, 16)

        balances = [self.balance(a) for _, a in accounts]
        self.assertEqual(sum(balances), total_before, "money appeared or disappeared")
        self.assertTrue(all(b >= 0 for b in balances))
        report = self.wallet.reconcile(self.admin)
        self.assertTrue(report["ok"], report)  # every balance matches its entries
        self.assertEqual(report["transactions"] - len(accounts) + len(refused), 16 * 100)

    def test_racing_withdrawals_cannot_overdraw(self):
        a, b = self.new_account(balance=1000), self.new_account()
        start = threading.Barrier(50)
        succeeded = []

        def worker():
            start.wait()
            try:
                self.wallet.transfer(self.alice, a, b, 100)
                succeeded.append(1)
            except WalletError:
                pass

        run_threads(worker, 50)
        self.assertEqual(len(succeeded), 10)  # exactly 1000 / 100
        self.assertEqual((self.balance(a), self.balance(b)), (0, 1000))


class PersistenceTests(WalletTestCase):
    def test_data_survives_a_restart(self):
        a, b = self.new_account(balance=1000), self.new_account()
        self.wallet.transfer(self.alice, a, b, 250, idempotency_key="before-restart")

        restarted = Wallet(self.db_path, clock=self.clock)  # a fresh process does exactly this

        self.assertEqual(restarted.get_account(self.admin, a)["balance"], 750)
        self.assertEqual(restarted.get_account(self.admin, b)["balance"], 250)
        # Idempotency keys survive too, so a retry after a restart is still safe.
        self.assertTrue(restarted.transfer(self.alice, a, b, 250, idempotency_key="before-restart")[2])
        self.assertEqual(restarted.get_account(self.admin, b)["balance"], 250)

    def test_migrations_are_recorded_and_not_reapplied(self):
        Wallet(self.db_path)
        Wallet(self.db_path)
        conn = sqlite3.connect(self.db_path)
        versions = [r[0] for r in conn.execute("SELECT version FROM schema_migrations")]
        conn.close()
        self.assertEqual(versions, [1, 2])

    def test_unversioned_database_is_refused_clearly(self):
        old = os.path.join(self._tmp.name, "old.db")
        conn = sqlite3.connect(old)
        conn.execute("CREATE TABLE accounts (id INTEGER PRIMARY KEY, balance INTEGER)")
        conn.close()
        with self.assertRaisesRegex(RuntimeError, "older, unversioned build"):
            Wallet(old)

    def test_backup_is_a_working_copy(self):
        a = self.new_account(balance=1234)
        copy = os.path.join(self._tmp.name, "backup.db")
        self.wallet.backup(copy)
        self.assertEqual(Wallet(copy).get_account(self.admin, a)["balance"], 1234)


class RateLimiterTests(unittest.TestCase):
    def test_token_bucket(self):
        clock = FakeClock(0)
        limiter = RateLimiter(per_minute=60, burst=3, clock=clock)
        self.assertEqual([limiter.allow("x")[0] for _ in range(4)], [True, True, True, False])
        self.assertEqual(limiter.allow("x"), (False, 1))
        self.assertTrue(limiter.allow("y")[0])  # other callers are unaffected
        clock.now += 1  # one token refills per second at 60/min
        self.assertTrue(limiter.allow("x")[0])
        self.assertFalse(limiter.allow("x")[0])


class ReconciliationLoopTests(unittest.TestCase):
    def test_mismatch_emits_critical_alert(self):
        class BrokenLedger:
            def _reconcile_invariants(self):
                return {
                    "ok": False,
                    "accounts_not_matching_entries": [{"id": "acc_example", "balance": 3, "entries_total": 2}],
                }

        class StopAfterFirstCheck:
            def is_set(self):
                return False

            def wait(self, _interval):
                return True

        with self.assertLogs("wallet.access", level="CRITICAL") as captured:
            _reconcile_loop(BrokenLedger(), StopAfterFirstCheck(), interval=3600)
        self.assertIn("ledger_reconciliation_failed", captured.output[0])
        self.assertIn("acc_example", captured.output[0])


class HttpTestCase(unittest.TestCase):
    server_options = {}
    scheme = "http"

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.db_path = os.path.join(self._tmp.name, "wallet.db")
        self.server = make_server(self.db_path, port=0, **self.server_options)
        self.base = f"{self.scheme}://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        _, self.admin_key = self.server.wallet.create_client("ops", "admin")

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self._tmp.cleanup()

    def request(self, method, path, body=None, key=None, headers=None, context=None):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.base + path, data=data, method=method, headers=headers or {})
        if data is not None:
            req.add_header("Content-Type", "application/json")
        if key:
            req.add_header("Authorization", f"Bearer {key}")
        try:
            with urllib.request.urlopen(req, context=context) as resp:
                raw, status, response_headers = resp.read(), resp.status, resp.headers
        except urllib.error.HTTPError as error:
            raw, status, response_headers = error.read(), error.code, error.headers
        is_json = response_headers.get("Content-Type", "").startswith("application/json")
        return status, json.loads(raw) if is_json else raw.decode(), response_headers

    def signup(self, name):
        status, body, _ = self.request("POST", "/v1/clients", {"name": name})
        self.assertEqual(status, 201)
        return body["api_key"]


class HttpTests(HttpTestCase):
    def test_full_flow_over_http(self):
        alice, bob = self.signup("alice"), self.signup("bob")

        status, a, _ = self.request("POST", "/v1/accounts", {"name": "Savings"}, key=alice)
        self.assertEqual((status, a["balance"], a["currency"]), (201, 0, "INR"))
        _, b, _ = self.request("POST", "/v1/accounts", {}, key=bob)

        status, dep, _ = self.request("POST", f"/v1/accounts/{a['id']}/deposits", {"amount": 5000}, key=self.admin_key)
        self.assertEqual((status, dep["balance"]), (201, 5000))

        transfer = {"from_account_id": a["id"], "to_account_id": b["id"], "amount": 2000}
        idem = {"Idempotency-Key": "http-1"}
        status, txn, headers = self.request("POST", "/v1/transfers", transfer, key=alice, headers=idem)
        self.assertEqual(status, 201)
        self.assertIsNone(headers.get("Idempotent-Replayed"))
        status, _, headers = self.request("POST", "/v1/transfers", transfer, key=alice, headers=idem)
        self.assertEqual((status, headers.get("Idempotent-Replayed")), (201, "true"))

        self.assertEqual(self.request("GET", f"/v1/accounts/{a['id']}", key=alice)[1]["balance"], 3000)
        self.assertEqual(self.request("GET", f"/v1/accounts/{b['id']}", key=bob)[1]["balance"], 2000)

        status, err, _ = self.request("POST", "/v1/transfers", {**transfer, "amount": 999_999}, key=alice)
        self.assertEqual((status, err["error"]["code"]), (409, "insufficient_funds"))

        status, page, _ = self.request("GET", f"/v1/accounts/{a['id']}/transactions?limit=1", key=alice)
        self.assertEqual((status, page["items"][0]["amount"]), (200, -2000))
        status, older, _ = self.request(
            "GET", f"/v1/accounts/{a['id']}/transactions?limit=5&cursor={page['next_cursor']}", key=alice)
        self.assertEqual([i["amount"] for i in older["items"]], [5000])

        status, rev, _ = self.request("POST", f"/v1/transactions/{txn['id']}/reversal", key=self.admin_key)
        self.assertEqual((status, rev["reverses_id"]), (201, txn["id"]))
        self.assertEqual(self.request("GET", f"/v1/transactions/{txn['id']}", key=bob)[1]["reversed_by"], rev["id"])

        status, report, _ = self.request("GET", "/v1/admin/reconciliation", key=self.admin_key)
        self.assertTrue(report["ok"], report)

    def test_authentication_and_authorization(self):
        alice, bob = self.signup("alice"), self.signup("bob")
        _, a, _ = self.request("POST", "/v1/accounts", {}, key=alice)

        status, err, headers = self.request("GET", f"/v1/accounts/{a['id']}")
        self.assertEqual((status, err["error"]["code"], headers["WWW-Authenticate"]), (401, "unauthenticated", "Bearer"))
        self.assertEqual(self.request("GET", f"/v1/accounts/{a['id']}", key="wk_wrong")[0], 401)
        self.assertEqual(self.request("GET", f"/v1/accounts/{a['id']}", key=bob)[0], 404)
        status, err, _ = self.request("POST", f"/v1/accounts/{a['id']}/deposits", {"amount": 10**6}, key=alice)
        self.assertEqual((status, err["error"]["code"]), (403, "forbidden"))
        self.assertEqual(self.request("GET", "/v1/admin/reconciliation", key=alice)[0], 403)
        self.assertEqual(self.request("GET", "/metrics", key=alice)[0], 403)

    def test_request_ids_logs_and_metrics(self):
        status, _, headers = self.request("GET", "/health", headers={"X-Request-Id": "trace-123"})
        self.assertEqual((status, headers["X-Request-Id"]), (200, "trace-123"))
        _, _, headers = self.request("GET", "/health", headers={"X-Request-Id": "bad id!"})
        self.assertRegex(headers["X-Request-Id"], r"^[0-9a-f]{32}$")  # replaced, not echoed
        self.assertEqual(headers["Cache-Control"], "no-store")

        with self.assertLogs("wallet.access", "INFO") as logs:
            self.request("GET", "/health")
        line = json.loads(logs.records[-1].getMessage())
        self.assertEqual((line["route"], line["status"]), ("health", 200))

        status, text, _ = self.request("GET", "/metrics", key=self.admin_key)
        self.assertEqual(status, 200)
        self.assertIn('wallet_http_requests_total{method="GET",route="health",status="200"}', text)

    def test_http_errors(self):
        self.assertEqual(self.request("GET", "/nope")[0], 404)
        self.assertEqual(self.request("GET", "/v1/transfers")[0], 405)
        key = self.signup("alice")
        status, err, _ = self.request("POST", "/v1/transfers", {"amount": 10}, key=key)
        self.assertEqual((status, err["error"]["code"]), (400, "invalid_request"))
        self.assertEqual(self.request("GET", "/v1/accounts/acc_x/transactions?limit=abc", key=key)[0], 400)

        def raw_post(data, headers):
            req = urllib.request.Request(self.base + "/v1/clients", data=data, method="POST", headers=headers)
            with self.assertRaises(urllib.error.HTTPError) as caught:
                urllib.request.urlopen(req)
            return caught.exception.code

        self.assertEqual(raw_post(b"not json", {"Content-Type": "application/json"}), 400)
        # A form post, the kind another website can send without CORS, is refused.
        self.assertEqual(raw_post(b"name=x", {"Content-Type": "application/x-www-form-urlencoded"}), 415)

    def test_foreign_host_or_origin_is_refused(self):
        # What a DNS-rebinding page would send: our IP, but its own hostname.
        self.assertEqual(self.request("GET", "/health", headers={"Host": "evil.example:8000"})[0], 403)
        body = {"name": "x"}
        self.assertEqual(self.request("POST", "/v1/clients", body, headers={"Origin": "http://evil.example"})[0], 403)
        self.assertEqual(self.request("POST", "/v1/clients", body, headers={"Origin": "http://localhost:3000"})[0], 201)

    def test_negative_content_length_is_rejected(self):
        conn = http.client.HTTPConnection("127.0.0.1", self.server.server_address[1], timeout=5)
        conn.putrequest("POST", "/v1/clients")
        conn.putheader("Content-Type", "application/json")
        conn.putheader("Content-Length", "-1")
        conn.endheaders()
        self.assertEqual(conn.getresponse().status, 400)
        conn.close()


class HttpRateLimitTests(HttpTestCase):
    server_options = {"rate_per_minute": 60, "burst": 3}

    def test_requests_over_the_limit_get_429(self):
        statuses = [self.request("GET", "/health")[0] for _ in range(4)]
        self.assertEqual(statuses, [200, 200, 200, 429])
        status, err, headers = self.request("GET", "/health")
        self.assertEqual((status, err["error"]["code"]), (429, "rate_limited"))
        self.assertGreaterEqual(int(headers["Retry-After"]), 1)

    def test_extra_keys_from_one_ip_do_not_buy_more_requests(self):
        keys = [self.signup("a"), self.signup("b")]  # anonymous bucket, not counted below
        statuses = [self.request("POST", "/v1/accounts", {}, key=keys[i % 2])[0] for i in range(4)]
        # Each client has used at most 2 of its own 3 tokens, but together
        # they've spent the IP's authenticated budget of 3.
        self.assertEqual(statuses, [201, 201, 201, 429])


class ProxyTests(unittest.TestCase):
    def test_client_ip_behind_trusted_proxies(self):
        proxies = parse_networks(["10.0.0.0/8"])
        # Not from a proxy: the header is ignored, whatever it says.
        self.assertEqual(client_ip("203.0.113.9", "1.2.3.4", proxies), "203.0.113.9")
        # From our proxy: take the right-most address that isn't ours.
        self.assertEqual(client_ip("10.0.0.5", "198.51.100.7", proxies), "198.51.100.7")
        # A forged left-hand entry can't be used to pick someone else's bucket.
        self.assertEqual(client_ip("10.0.0.5", "6.6.6.6, 198.51.100.7, 10.0.0.9", proxies), "198.51.100.7")
        self.assertEqual(client_ip("10.0.0.5", "garbage", proxies), "10.0.0.5")
        self.assertEqual(client_ip("10.0.0.5", None, proxies), "10.0.0.5")


class HttpProxyTests(HttpTestCase):
    server_options = {"trusted_proxies": ["127.0.0.1"], "rate_per_minute": 60, "burst": 2}

    def test_users_behind_a_proxy_get_separate_budgets(self):
        as_user = lambda ip: self.request("GET", "/health", headers={"X-Forwarded-For": ip})[0]
        self.assertEqual([as_user("198.51.100.1") for _ in range(3)], [200, 200, 429])
        self.assertEqual(as_user("198.51.100.2"), 200)  # a different user isn't locked out

    def test_a_forged_extra_header_line_does_not_pick_the_bucket(self):
        def send(forged):
            conn = http.client.HTTPConnection("127.0.0.1", self.server.server_address[1], timeout=5)
            conn.putrequest("GET", "/health")
            conn.putheader("X-Forwarded-For", forged)  # the client's own line
            conn.putheader("X-Forwarded-For", "198.51.100.50")  # the line our proxy appended
            conn.endheaders()
            status = conn.getresponse().status
            conn.close()
            return status

        # A new forged address each time must not buy a fresh bucket.
        self.assertEqual([send(f"6.6.6.{i}") for i in range(3)], [200, 200, 429])


class HttpAnonymousBudgetTests(HttpTestCase):
    server_options = {"rate_per_minute": 60, "burst": 3}

    def test_anonymous_traffic_cannot_spend_the_authenticated_budget(self):
        key = self.signup("alice")  # anonymous: 1 of 3
        self.assertEqual([self.request("GET", "/health")[0] for _ in range(3)], [200, 200, 429])
        self.assertEqual(self.request("POST", "/v1/accounts", {}, key=key)[0], 201)


@unittest.skipUnless(os.name == "nt", "Windows ACL check")
class AdminKeyFileTests(unittest.TestCase):
    def test_key_file_is_private_to_the_current_user(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            db = os.path.join(tmp, "w.db")
            path = write_bootstrap_admin_key(Wallet(db), db)
            acl = subprocess.run(["icacls", path], capture_output=True, text=True).stdout
            user = subprocess.run(["whoami"], capture_output=True, text=True).stdout.strip()
            grants = [line for line in acl.splitlines()[:-2] if ":" in line.replace(path, "")]
            self.assertEqual(len(grants), 1, acl)  # exactly one entry, and no inherited ones
            self.assertIn(user.lower(), grants[0].lower())
            with open(path) as f:
                self.assertTrue(Wallet(db).authenticate(f.read().strip()))


class HttpSignupLimitTests(HttpTestCase):
    def test_signups_have_a_small_separate_budget(self):
        statuses = [self.request("POST", "/v1/clients", {"name": f"c{i}"})[0] for i in range(6)]
        self.assertEqual(statuses, [201] * 5 + [429])
        self.assertEqual(self.request("GET", "/health")[0], 200)  # other routes unaffected


class HttpConnectionLimitTests(HttpTestCase):
    server_options = {"max_per_ip": 2, "deadline": 1}

    def connect(self):
        return socket.create_connection(("127.0.0.1", self.server.server_address[1]), timeout=5)

    def test_one_ip_cannot_hold_every_slot(self):
        idle = [self.connect(), self.connect()]  # hold both of this IP's slots
        time.sleep(0.2)
        third = self.connect()
        third.sendall(b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n")
        try:
            reply = third.recv(100)
        except ConnectionError:
            reply = b""
        self.assertEqual(reply, b"")  # closed without being served
        for s in idle + [third]:
            s.close()

    def test_slow_clients_are_cut_off_at_the_deadline(self):
        slow = self.connect()
        slow.sendall(b"GET /health HTTP/1.1\r\n")  # start a request, never finish it
        started = time.monotonic()
        try:
            reply = slow.recv(100)
        except ConnectionError:
            reply = b""
        self.assertEqual(reply, b"")
        self.assertLess(time.monotonic() - started, 4)  # the deadline (1s), not the 10s read timeout
        slow.close()
        time.sleep(0.2)
        self.assertEqual(self.request("GET", "/health")[0], 200)  # its slots were given back


@unittest.skipUnless(shutil.which("openssl"), "openssl is needed to make a test certificate")
class HttpsTests(HttpTestCase):
    scheme = "https"

    def setUp(self):
        self._certs = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.cert = os.path.join(self._certs.name, "cert.pem")
        key = os.path.join(self._certs.name, "key.pem")
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
             "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1",
             "-keyout", key, "-out", self.cert],
            check=True, capture_output=True,
        )
        self.server_options = {"tls_cert": self.cert, "tls_key": key}
        super().setUp()

    def tearDown(self):
        super().tearDown()
        self._certs.cleanup()

    def test_serves_over_tls(self):
        context = ssl.create_default_context(cafile=self.cert)
        status, body, headers = self.request("GET", "/health", context=context)
        self.assertEqual((status, body), (200, {"status": "ok"}))
        self.assertIn("max-age", headers["Strict-Transport-Security"])


def run_threads(target, count):
    threads = [threading.Thread(target=target) for _ in range(count)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()


if __name__ == "__main__":
    unittest.main()
