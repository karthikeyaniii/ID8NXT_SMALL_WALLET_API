# Small Wallet API

A wallet service. Accounts hold a balance in paise (integers only, so there are no rounding errors), and money moves between them. It uses only the Python 3.10+ standard library and SQLite, so there is nothing to install.

This project was built and reviewed with Codex.

## Run it

```sh
python server.py              # serves http://127.0.0.1:8000, data in ./wallet.db
python -m unittest -v         # 56 tests (about a minute; TLS test needs OpenSSL)
```

On first start the server creates an admin client and writes its API key to `wallet.db.admin-key`, a file only you can read. The key is never printed, so it doesn't end up in logs.

## Try it

```sh
J='Content-Type: application/json'
ADMIN=$(cat wallet.db.admin-key)

# Anyone can sign up as a client and get an API key
ALICE=$(curl -s -H "$J" -XPOST localhost:8000/v1/clients -d '{"name":"alice"}' | python -c "import sys,json;print(json.load(sys.stdin)['api_key'])")
BOB=$(curl -s -H "$J" -XPOST localhost:8000/v1/clients -d '{"name":"bob"}' | python -c "import sys,json;print(json.load(sys.stdin)['api_key'])")

curl -H "$J" -H "Authorization: Bearer $ALICE" -XPOST localhost:8000/v1/accounts -d '{"name":"Savings"}'
curl -H "$J" -H "Authorization: Bearer $BOB"   -XPOST localhost:8000/v1/accounts -d '{}'
# Replace these placeholders with the real acc_... ids returned above.
# Deposits are admin-only; transfers are initiated by the source account owner.
curl -H "$J" -H "Authorization: Bearer $ADMIN" -XPOST localhost:8000/v1/accounts/ALICE_ACCOUNT_ID/deposits -d '{"amount":10000}'
curl -H "$J" -H "Authorization: Bearer $ALICE" -H 'Idempotency-Key: pay-1' -XPOST localhost:8000/v1/transfers \
     -d '{"from_account_id":"ALICE_ACCOUNT_ID","to_account_id":"BOB_ACCOUNT_ID","amount":2500}'
curl -H "Authorization: Bearer $ALICE" localhost:8000/v1/accounts/ALICE_ACCOUNT_ID
```

## API

Every route except `/health` and `POST /v1/clients` needs `Authorization: Bearer <api key>`. POST bodies must be JSON.

| Method | Path | Who | What |
|---|---|---|---|
| POST | `/v1/clients` | anyone | Sign up. Returns `{"client", "api_key"}`. The key is shown only once. |
| POST | `/v1/accounts` | any client | `{"name"?, "currency"?}`. The currency defaults to INR. The caller becomes the owner. |
| GET | `/v1/accounts/{id}` | owner, admin | The account and its balance. |
| GET | `/v1/accounts/{id}/transactions?limit=&cursor=` | owner, admin | History, newest first. Pass `next_cursor` back to get the next page. |
| POST | `/v1/accounts/{id}/deposits` | **admin** | `{"amount"}`: money arriving from outside. |
| POST | `/v1/transfers` | owner of the source account | `{"from_account_id", "to_account_id", "amount"}` |
| GET | `/v1/transactions/{id}` | the parties, admin | The transaction, its entries, and what reversed it, if anything. |
| POST | `/v1/transactions/{id}/reversal` | **admin** | Undo a deposit or transfer by posting its exact opposite. |
| GET | `/v1/admin/reconciliation` | **admin** | Checks the ledger's invariants. See below. |
| GET | `/metrics` | **admin** | Prometheus-format request counts and latency. |
| GET | `/health` | anyone | Liveness check. |

Any POST may send an `Idempotency-Key` header. Every response carries an `X-Request-Id` header: the one you sent, or a new one.

Every error has the form `{"error": {"code", "message"}}`:

| Status | Code | When |
|---|---|---|
| 400 | `invalid_request` | Bad amount (not a positive integer, or over 10^12), bad id, a transfer to the same account, or bad JSON. |
| 401 | `unauthenticated` | The API key is missing or wrong. |
| 403 | `forbidden` | The route needs an admin. |
| 403 | `forbidden_host` | The `Host` or `Origin` header isn't on the allowlist. This blocks DNS rebinding. |
| 404 | `account_not_found`, `transaction_not_found` | It doesn't exist, **or you aren't allowed to see it**. Never 403, so nobody can probe which ids exist. |
| 405 | `method_not_allowed` | |
| 409 | `insufficient_funds` | The transfer or reversal would take a balance below zero. Nothing moves. |
| 409 | `already_reversed` | |
| 415 | `unsupported_media_type` | A POST that isn't JSON. This stops cross-site form posts. |
| 422 | `currency_mismatch`, `balance_limit_exceeded`, `cannot_reverse`, `idempotency_key_reused` | |
| 429 | `rate_limited` | Too many requests. Wait for the number of seconds in `Retry-After`. |

## Design

The code is in three files:
- **[wallet.py](wallet.py):** all the rules, including who may do what. Every caller gets the same checks.
- **[server.py](server.py):** transport only. Routing, authentication, rate limits, logs, metrics and TLS.
- **[test_wallet.py](test_wallet.py):** the tests.

**Double-entry ledger.** Every money movement is a `transaction` made of `entries` that sum to zero:
- A transfer is −amount on the sender and +amount on the receiver.
- A deposit is −amount on a system account per currency (`sys_external_inr`, which stands for "money from outside") and +amount on the user's account.

Each account's `balance` column is a cached total of its entries, updated in the same database transaction. `/v1/admin/reconciliation` checks three invariants from one consistent snapshot:
- every balance equals the sum of its entries;
- every transaction sums to zero;
- each currency's total across all accounts is zero.

**Balances never go below zero.** Writes run in a single `BEGIN IMMEDIATE` transaction, which takes SQLite's write lock, so they happen one at a time. The code checks every leg of a transaction before it writes anything. A `CHECK` constraint on the table backs that up: when I removed the code check in a test, the database still refused the negative balance.

**Scheduled reconciliation.** At startup and every hour, the service checks that cached balances match ledger entries and that transactions still balance. A mismatch is written as a critical structured log event (`ledger_reconciliation_failed`) with the report, so host log monitoring can alert an operator. Set `WALLET_RECONCILE_INTERVAL_SECONDS` to change the interval.

**Reversals instead of edits.** Nothing is ever changed or deleted, and mistakes are undone with an opposite transaction. A transaction can be reversed at most once; a `UNIQUE` constraint on `reverses_id` enforces this. A reversal can't itself be reversed. A reversal is refused if the money has already been spent.

**Authorization.**
- Clients authenticate with random 256-bit API keys. Only a SHA-256 hash of each key is stored.
- `revoke-client` disables a key at once.
- The admin set through `WALLET_ADMIN_KEY` has a fixed id, so changing the variable replaces the old key instead of leaving it valid.
- If that key has been revoked, the server refuses to start rather than bring it back.
- The generated key file is created private, with its permissions set in the same call that creates it: mode 0600 on Linux and macOS, and an owner-only access list through the Windows API on Windows. There is never a moment when the file exists with looser access, and no helper program is launched. If this fails, the server won't write the key.
- A client can only read and spend from accounts it owns. Admins can read any account, but can't spend from accounts they don't own; they fix mistakes with reversals.
- Only admins can deposit, because deposits create money in the system.
- Ids are random UUIDs (`acc_…`, `txn_…`), not 1, 2, 3.

**Idempotency.** Keys are scoped per client and expire after 24 hours. A background thread removes expired keys every hour. The key lookup, the money movement, the audit row and the saved response all commit in one transaction. Business outcomes are saved, including a refusal: retrying a refused transfer with the same key is still refused, even if money has arrived since. A request with bad input isn't saved, so you can fix it and reuse the key.

**Audit log.** Every write and every business refusal is recorded with the client, the request id, the action and the outcome. Each transaction also records the client and request id that created it.

**Schema migrations.** Migrations are numbered and recorded in `schema_migrations`, and are applied when the database opens. A migration that is half-applied rolls back.

**Hardening at the HTTP layer:**
- Token-bucket rate limits:
  - Every request counts against its IP address, and authenticated requests also count against the client. Creating more keys from one IP doesn't buy more requests.
  - Anonymous and authenticated traffic have separate per-IP budgets, so anonymous traffic can't use up the budget of signed-in clients behind the same IP.
  - Signups have a separate, smaller budget of 20 per hour per IP.
  - Failed logins count against the IP, which slows down key guessing.
  - Behind a reverse proxy, set `TRUSTED_PROXIES`. The client's IP is then taken from the right-most untrusted `X-Forwarded-For` entry. From any other peer the header is ignored, so it can't be forged.
- Connection limits:
  - At most 64 connections are handled at once, and at most 16 from one IP.
  - When every slot is busy, new connections are closed rather than queued.
  - Each connection has a 30-second deadline covering the TLS handshake, headers and body. This stops clients that send one byte at a time.
- Bodies are capped at 64 KB, and malformed `Content-Length` values are rejected.
- `Host`/`Origin` allowlist, JSON-only POSTs, and `Cache-Control: no-store` / `nosniff` headers.
- Optional TLS 1.2+, with HSTS.
- One JSON access-log line per request, with request ids.

## Operations

| Setting | Default | |
|---|---|---|
| `PORT`, `HOST` | `8000`, `127.0.0.1` | |
| `WALLET_DB` or `--db` | `wallet.db` | |
| `WALLET_ADMIN_KEY` | (none) | The admin key, at least 32 characters. Use this instead of the generated key file. Changing it replaces the old key. |
| `ALLOWED_HOSTS` | (none) | Extra hostnames to serve besides localhost, comma-separated. |
| `TLS_CERT_FILE`, `TLS_KEY_FILE` | (none) | Serve HTTPS. |
| `RATE_LIMIT_PER_MINUTE`, `RATE_LIMIT_BURST` | `600`, `100` | |
| `SIGNUPS_PER_HOUR` | `20` | Per IP. |
| `MAX_WORKERS`, `MAX_CONNECTIONS_PER_IP` | `64`, `16` | |
| `CONNECTION_DEADLINE_SECONDS` | `30` | |
| `WALLET_RECONCILE_INTERVAL_SECONDS` | `3600` | Seconds between ledger checks; the first check runs at startup. |
| `TRUSTED_PROXIES` | (none) | IPs or CIDR ranges of your reverse proxies, comma-separated. These are exempt from the per-IP connection cap, and their `X-Forwarded-For` header is trusted. |

```sh
python server.py create-client ops --admin     # make another admin key
python server.py revoke-client cli_...         # disable a key immediately
python server.py backup backups/wallet-copy.db # consistent copy, safe while the server runs
```

## How I checked it

- **56 tests:**
  - The two the brief asks for: a transfer that works and a transfer that's refused.
  - Authorization rules.
  - The double-entry invariants, including detecting a balance edited outside the API.
  - Reversals, currency mismatch, the balance limit, and pagination.
  - Idempotency, including per-client scoping, expiry with a fake clock, and 20 threads sending the same key at once.
  - The audit log.
  - Concurrency: 16 threads × 100 random transfers keep money conserved and the ledger reconciled. In another test, 50 threads race to drain an account and exactly 10 succeed.
  - Restart, migrations, backup, and key revocation and rotation, including that a restart cannot revive a revoked key.
  - Rate limits, including the per-IP budget shared across keys, the separate anonymous budget, the signup budget, and client IPs behind a trusted proxy, including a forged extra `X-Forwarded-For` line.
  - Connection limits, including the per-IP cap and slow clients being cut off at the deadline.
  - The Windows access list on the admin key file.
  - HTTP end to end, including over real TLS.
- **Checking the tests catch bugs:** I broke copies of the code four ways and confirmed tests failed each time:
  - no overdraft check;
  - anyone can spend from any account;
  - anyone can deposit;
  - idempotency keys shared between clients.
- **By hand:** I ran the real server and command-line tool, restarted it, and checked that balances, keys and reconciliation survived.

## What this still is not

These are infrastructure jobs, not code. I left them out on purpose, because they would break "runs with one command, nothing to install":

- **Row-level locking.** SQLite has one writer, so transfers between unrelated accounts still wait for each other. The next step is Postgres with `SELECT … FOR UPDATE` on just the two accounts, always locked in id order to avoid deadlocks.
- **High availability.** That means replication, failover, and backups on a schedule. `backup` is the building block; scheduling it and storing copies off the machine belongs to the platform.
- **A production web server.** `http.server` from the standard library, with the limits above, is fine for this. Real traffic should run behind a reverse proxy or a WSGI/ASGI server that terminates TLS and absorbs slow clients.
- **Key management.** Keys can be revoked, and rotated by revoking one and creating another. They don't expire, though, and have no scopes. A real system would use OAuth, or keys with scopes and expiry.
- **Edge protection.** Per-IP limits don't stop an attack spread across many IP addresses. That needs a CDN or load balancer in front.

## What I'd change next

When moving to Postgres, I'd make `balance` a derived total updated only by the ledger, so no code path can write it directly. The scheduled check reports manual edits and other drift through critical logs; a production deployment should route those logs into an alerting system.
