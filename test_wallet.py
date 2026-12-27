"""Run with:  python -m unittest -v"""

import json
import os
import random
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

from server import make_server
from wallet import Wallet, WalletError


class WalletTestCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.db_path = os.path.join(self._tmp.name, "wallet.db")
        self.wallet = Wallet(self.db_path)

    def tearDown(self):
        self._tmp.cleanup()

    def new_account(self, balance=0):
        _, account, _ = self.wallet.create_account()
        if balance:
            self.wallet.deposit(account["id"], balance)
        return account["id"]

    def balance(self, account_id):
        return self.wallet.get_account(account_id)["balance"]


class CoreTests(WalletTestCase):
    def test_transfer_that_works(self):
        a, b = self.new_account(1000), self.new_account()

        status, transfer, _ = self.wallet.transfer(a, b, 400)

        self.assertEqual(status, 201)
        self.assertEqual(transfer["amount"], 400)
        self.assertEqual(self.balance(a), 600)
        self.assertEqual(self.balance(b), 400)

    def test_transfer_refused_when_it_would_go_below_zero(self):
        a, b = self.new_account(100), self.new_account(50)

        with self.assertRaises(WalletError) as caught:
            self.wallet.transfer(a, b, 101)

        self.assertEqual(caught.exception.status, 409)
        self.assertEqual(caught.exception.code, "insufficient_funds")
        self.assertEqual(self.balance(a), 100)  # nothing moved
        self.assertEqual(self.balance(b), 50)

    def test_transfer_of_exact_balance_is_allowed(self):
        a, b = self.new_account(100), self.new_account()
        self.wallet.transfer(a, b, 100)
        self.assertEqual(self.balance(a), 0)
        self.assertEqual(self.balance(b), 100)

    def test_bad_input_is_rejected(self):
        a, b = self.new_account(100), self.new_account()
        for amount in (0, -5, 1.5, "10", None, True, 10**13):
            with self.subTest(amount=amount):
                with self.assertRaises(WalletError) as caught:
                    self.wallet.transfer(a, b, amount)
                self.assertEqual(caught.exception.status, 400)
                with self.assertRaises(WalletError):
                    self.wallet.deposit(a, amount)
        with self.assertRaises(WalletError) as caught:
            self.wallet.transfer(a, a, 10)
        self.assertEqual(caught.exception.status, 400)
        self.assertEqual(self.balance(a), 100)

    def test_unknown_account_is_404(self):
        a = self.new_account(100)
        for call in (
            lambda: self.wallet.get_account(999),
            lambda: self.wallet.deposit(999, 10),
            lambda: self.wallet.transfer(a, 999, 10),
            lambda: self.wallet.transfer(999, a, 10),
        ):
            with self.assertRaises(WalletError) as caught:
                call()
            self.assertEqual(caught.exception.status, 404)
        self.assertEqual(self.balance(a), 100)


class IdempotencyTests(WalletTestCase):
    def test_repeated_deposit_applies_once(self):
        a = self.new_account()
        first = self.wallet.deposit(a, 500, idempotency_key="dep-1")
        second = self.wallet.deposit(a, 500, idempotency_key="dep-1")

        self.assertEqual(self.balance(a), 500)
        self.assertEqual(first[:2], second[:2])  # same status and body
        self.assertFalse(first[2])
        self.assertTrue(second[2])  # flagged as a replay

    def test_repeated_transfer_applies_once(self):
        a, b = self.new_account(1000), self.new_account()
        for _ in range(3):
            self.wallet.transfer(a, b, 300, idempotency_key="t-1")
        self.assertEqual(self.balance(a), 700)
        self.assertEqual(self.balance(b), 300)

    def test_same_key_for_a_different_request_is_rejected(self):
        a, b = self.new_account(1000), self.new_account()
        self.wallet.transfer(a, b, 300, idempotency_key="t-1")
        with self.assertRaises(WalletError) as caught:
            self.wallet.transfer(a, b, 301, idempotency_key="t-1")
        self.assertEqual(caught.exception.status, 422)
        self.assertEqual(self.balance(a), 700)

    def test_refused_transfer_is_replayed_as_refused(self):
        a, b = self.new_account(100), self.new_account()
        status, body, replayed = self.wallet.transfer(a, b, 500, idempotency_key="t-2")
        self.assertEqual((status, body["error"]["code"], replayed), (409, "insufficient_funds", False))

        # Even after money arrives, the same key returns the same answer.
        self.wallet.deposit(a, 1000)
        status, _, replayed = self.wallet.transfer(a, b, 500, idempotency_key="t-2")
        self.assertEqual((status, replayed), (409, True))
        self.assertEqual(self.balance(b), 0)

    def test_concurrent_duplicates_apply_once(self):
        a, b = self.new_account(1000), self.new_account()
        start = threading.Barrier(20)

        def send():
            start.wait()
            self.wallet.transfer(a, b, 100, idempotency_key="same")

        run_threads(send, 20)
        self.assertEqual(self.balance(b), 100)


class ConcurrencyTests(WalletTestCase):
    def test_random_concurrent_transfers_conserve_money(self):
        accounts = [self.new_account(10_000) for _ in range(10)]
        total_before = sum(self.balance(a) for a in accounts)
        start = threading.Barrier(16)
        refused = []

        def worker():
            rng = random.Random()
            start.wait()
            for _ in range(100):
                src, dst = rng.sample(accounts, 2)
                try:
                    self.wallet.transfer(src, dst, rng.randint(1, 5_000))
                except WalletError as error:
                    self.assertEqual(error.code, "insufficient_funds")
                    refused.append(error)

        run_threads(worker, 16)

        balances = [self.balance(a) for a in accounts]
        self.assertEqual(sum(balances), total_before, "money appeared or disappeared")
        self.assertTrue(all(b >= 0 for b in balances))

        # Every balance must also match what the ledger says happened to it.
        conn = self.wallet._connect()
        try:
            for account_id, balance in zip(accounts, balances):
                incoming = conn.execute(
                    "SELECT COALESCE(SUM(amount), 0) FROM ledger WHERE to_account_id = ?",
                    (account_id,),
                ).fetchone()[0]
                outgoing = conn.execute(
                    "SELECT COALESCE(SUM(amount), 0) FROM ledger WHERE from_account_id = ?",
                    (account_id,),
                ).fetchone()[0]
                self.assertEqual(balance, incoming - outgoing)
            transfers = conn.execute("SELECT COUNT(*) FROM ledger WHERE kind = 'transfer'").fetchone()[0]
        finally:
            conn.close()
        self.assertEqual(transfers + len(refused), 16 * 100)

    def test_racing_withdrawals_cannot_overdraw(self):
        a, b = self.new_account(1000), self.new_account()
        start = threading.Barrier(50)
        succeeded = []

        def worker():
            start.wait()
            try:
                self.wallet.transfer(a, b, 100)
                succeeded.append(1)
            except WalletError:
                pass

        run_threads(worker, 50)
        self.assertEqual(len(succeeded), 10)  # exactly 1000 / 100
        self.assertEqual(self.balance(a), 0)
        self.assertEqual(self.balance(b), 1000)


class PersistenceTests(WalletTestCase):
    def test_data_survives_a_restart(self):
        a, b = self.new_account(1000), self.new_account()
        self.wallet.transfer(a, b, 250, idempotency_key="before-restart")

        restarted = Wallet(self.db_path)  # a fresh process would do exactly this

        self.assertEqual(restarted.get_account(a)["balance"], 750)
        self.assertEqual(restarted.get_account(b)["balance"], 250)
        # Idempotency keys survive too, so a retry after a restart is still safe.
        restarted.transfer(a, b, 250, idempotency_key="before-restart")
        self.assertEqual(restarted.get_account(b)["balance"], 250)


class HttpTests(WalletTestCase):
    def setUp(self):
        super().setUp()
        self.server = make_server(self.db_path, port=0)
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        super().tearDown()

    def request(self, method, path, body=None, headers=None):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.base + path, data=data, method=method, headers=headers or {})
        req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req) as resp:
                return resp.status, json.loads(resp.read()), resp.headers
        except urllib.error.HTTPError as error:
            return error.code, json.loads(error.read()), error.headers

    def test_full_flow_over_http(self):
        status, a, _ = self.request("POST", "/accounts", {"name": "Asha"})
        self.assertEqual((status, a["balance"], a["name"]), (201, 0, "Asha"))
        _, b, _ = self.request("POST", "/accounts", {})

        status, dep, _ = self.request("POST", f"/accounts/{a['id']}/deposits", {"amount": 5000})
        self.assertEqual((status, dep["balance"]), (201, 5000))

        transfer = {"from_account_id": a["id"], "to_account_id": b["id"], "amount": 2000}
        key = {"Idempotency-Key": "http-1"}
        status, _, headers = self.request("POST", "/transfers", transfer, key)
        self.assertEqual(status, 201)
        self.assertIsNone(headers.get("Idempotent-Replayed"))
        status, _, headers = self.request("POST", "/transfers", transfer, key)
        self.assertEqual((status, headers.get("Idempotent-Replayed")), (201, "true"))

        self.assertEqual(self.request("GET", f"/accounts/{a['id']}")[1]["balance"], 3000)
        self.assertEqual(self.request("GET", f"/accounts/{b['id']}")[1]["balance"], 2000)

        status, err, _ = self.request("POST", "/transfers", {**transfer, "amount": 999_999})
        self.assertEqual((status, err["error"]["code"]), (409, "insufficient_funds"))

    def test_http_errors(self):
        self.assertEqual(self.request("GET", "/accounts/42")[0], 404)
        self.assertEqual(self.request("GET", "/nope")[0], 404)
        status, err, _ = self.request("POST", "/transfers", {"amount": 10})
        self.assertEqual((status, err["error"]["code"]), (400, "invalid_request"))

        def raw_post(data, headers):
            req = urllib.request.Request(self.base + "/accounts", data=data, method="POST", headers=headers)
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
        self.assertEqual(self.request("POST", "/accounts", body, {"Origin": "http://evil.example"})[0], 403)
        self.assertEqual(self.request("POST", "/accounts", body, {"Origin": "http://localhost:3000"})[0], 201)
        self.assertEqual(self.request("GET", "/health", headers={"Host": "localhost:8000"})[0], 200)

    def test_negative_content_length_is_rejected(self):
        import http.client
        conn = http.client.HTTPConnection("127.0.0.1", self.server.server_address[1], timeout=5)
        conn.putrequest("POST", "/accounts")
        conn.putheader("Content-Type", "application/json")
        conn.putheader("Content-Length", "-1")
        conn.endheaders()
        self.assertEqual(conn.getresponse().status, 400)
        conn.close()


def run_threads(target, count):
    threads = [threading.Thread(target=target) for _ in range(count)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()


if __name__ == "__main__":
    unittest.main()
