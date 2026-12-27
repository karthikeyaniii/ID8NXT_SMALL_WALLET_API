# Small Wallet API

A small wallet service. Accounts hold a balance in paise (integers only, so there are no rounding errors), and money moves between them. It uses only the Python 3.10+ standard library and SQLite, so there is nothing to install.

## Run it

```sh
python server.py              # serves http://127.0.0.1:8000, data in ./wallet.db
python -m unittest -v         # runs the tests (about 30s, mostly the concurrency tests)
```

You can set `PORT`, `HOST` and `WALLET_DB` to change the port, host and database file. The server only answers requests addressed to `localhost` or `127.0.0.1`. To serve another hostname, list it in `ALLOWED_HOSTS` (comma-separated), for example when deploying.

## API

| Method | Path | Body | Success |
|---|---|---|---|
| POST | `/accounts` | `{"name": "Asha"}` (optional) | `201` `{"id", "name", "balance"}` |
| GET | `/accounts/{id}` | | `200` `{"id", "name", "balance"}` |
| POST | `/accounts/{id}/deposits` | `{"amount": 5000}` | `201` `{"id", "account_id", "amount", "balance"}` |
| POST | `/transfers` | `{"from_account_id": 1, "to_account_id": 2, "amount": 2500}` | `201` `{"id", "from_account_id", "to_account_id", "amount"}` |

Every error has the form `{"error": {"code", "message"}}`:

- `400 invalid_request`: the amount isn't a positive integer, is over 10^12, or the transfer is to the same account.
- `404 account_not_found`: one of the accounts doesn't exist.
- `409 insufficient_funds`: the transfer would take the balance below zero. Nothing moves.
- `422 idempotency_key_reused`: the key was already used for a different request.
- `415 unsupported_media_type`: a POST without `Content-Type: application/json`. This stops other websites from sending cross-site form posts to a server running on your machine.
- `403 forbidden_host`: the `Host` or `Origin` header names a hostname not on the allowlist. This blocks DNS rebinding, where a malicious site makes your browser treat it as `localhost`.

```sh
curl -H 'Content-Type: application/json' -XPOST localhost:8000/accounts -d '{"name":"Asha"}'
curl -H 'Content-Type: application/json' -XPOST localhost:8000/accounts -d '{"name":"Ravi"}'
curl -H 'Content-Type: application/json' -XPOST localhost:8000/accounts/1/deposits -d '{"amount":10000}'
curl -H 'Content-Type: application/json' -XPOST localhost:8000/transfers -H 'Idempotency-Key: abc' \
     -d '{"from_account_id":1,"to_account_id":2,"amount":2500}'
curl localhost:8000/accounts/1
```

## How it works

- **[wallet.py](wallet.py)** holds all the rules. **[server.py](server.py)** is a thin HTTP layer over it. **[test_wallet.py](test_wallet.py)** holds the tests.
- **No negative balances.** Each write runs in one `BEGIN IMMEDIATE` transaction, which takes SQLite's write lock, so transfers run one at a time. The debit is `UPDATE … SET balance = balance - ? WHERE id = ? AND balance >= ?`. If no row changes, the transfer is refused. A `CHECK (balance >= 0)` constraint on the table is the last line of defence.
- **Ledger.** Every deposit and transfer is also written to an append-only `ledger` table. The tests check that each balance equals what the ledger says came in minus what went out.
- **Idempotency.** Any POST can send an `Idempotency-Key` header. The key lookup, the money movement and the saved response all commit in the same transaction. A crash therefore can't leave money moved without the key recorded, or the other way round. A repeat returns the saved response with `Idempotent-Replayed: true`. Business outcomes are saved, including a refusal: retrying a refused transfer with the same key is still refused, even if money has arrived since. A request with bad input is not saved, so you can fix it and reuse the key.
- **Survives restarts.** Data is kept in a SQLite file, in WAL mode.

## How I checked it

- **Required tests:** a transfer that works and a transfer that's refused (`CoreTests`).
- **Stretch tests:**
  - Idempotency: repeats, a key reused for a different request, a refusal replayed, and 20 threads sending the same key at once.
  - Concurrency: 16 threads × 100 random transfers. Money is conserved, no balance goes negative, and every balance matches the ledger. Separately, 50 threads race to take 100 from an account holding 1000, and exactly 10 succeed.
  - Restart: data and idempotency keys survive reopening the database.
  - HTTP: the full flow against the real server.
- **Checking the tests:** I removed the `balance >= ?` guard and the `CHECK` constraint from a copy, and three tests failed: the refused-transfer test and both concurrency tests.
- **By hand:** I ran the server with curl, restarted it, and the balances were still there.

## What I'd change

**Move to Postgres with row-level locks.** `BEGIN IMMEDIATE` locks the whole database for every write. That is simple and correct, but every transfer waits on every other transfer, even when they touch different accounts. With Postgres, I'd lock only the two account rows (`SELECT … FOR UPDATE`, always in id order to avoid deadlocks). Unrelated transfers could then run in parallel.

Other things I'd add with more time:

- Idempotency keys are global and never expire. I'd scope them per client and expire them after about 24 hours.
- There is no authentication: anyone can move money out of any account.
- The ledger is only written to. It's never used as the source of truth or reconciled against balances in production.
