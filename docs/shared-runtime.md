# Shared authentication runtime

PostgreSQL stores for the same authentication authority serialize pending-ticket
capacity checks and insertion with a database-wide transaction lock. Other
runtime transitions lock only their ticket, challenge and wallet rows, in that
order. Each process retains one exclusive database connection; rate-limit state
has a separate local lock. Keep separate application authorities in separate
databases. Backend selection, existing startup schema provisioning and the default
SQLite backend are unchanged.

Signature verification runs outside the transaction. Final approval rechecks the
exact challenge, current pending ticket, their binding and expiry, and the current
wallet permission after acquiring the locks. PostgreSQL reads `clock_timestamp()`
after all row-lock waits. Session insertion, ticket transition and challenge
consumption commit together. An expired session fails its direct lookup. The
challenge bytes, signature verifier, cookies, public API and per-process rate
limits retain their existing contracts. PostgreSQL lookups filter expiry without
deleting unrelated rows; expired approved tickets remain readable until their
retention ends. Ticket creation
cleans at most 128 expired rows from each TTL table, skipping locked rows, before
the capacity transaction. Capacity counts only unexpired pending tickets regardless
of cleanup progress. Event streams use the existing bounded threadpool for database
work, including rate-limit audits, and look for a change every two seconds.
No connection is held across an event yield or polling sleep. On a stop the service
gives running requests five seconds and then closes what is still open, such as
event streams; keep the stop timeout of the service manager longer than that.

Approved tickets are deleted 24 hours after their expiry and audit records after 30
days. Every process looks for them at its start and then once per hour, beside the
logins and also without any. With PostgreSQL one statement deletes at most 128 of
each, and an advisory lock lets one process of all hosts delete at a time; after a
full batch the next one follows a second later. A failed cleanup logs a warning and
is tried again in the next hour. The deletion is final: export the state first if
older records are still needed.
Records written by earlier versions keep their original form until they reach that
age.

Before the first application statement of an operation, the retained PostgreSQL
session must pass a writable-primary check. If the session was lost, for example
after a primary switchover, or fails that check, it is closed and the process
reconnects once using the configured connection string, with a five-second
timeout per address attempt, and repeats the check on the new session; only then
does application SQL run. If the reconnect or the repeated check fails, the
operation fails without application SQL, and a later independent operation may
try again. Once an operation has sent application SQL, a lost session fails it
without any SQL or commit retry. Reconnection never reruns schema migration or
bootstrap. A lost commit acknowledgement remains uncertain: inspect the shared
state before deciding on any new action. `/health` and `/api/health`
check the actual datastore tables and, for PostgreSQL, the writable-primary
binding; unavailable storage returns HTTP 503 with `ok: false`. Healthy responses
and the existing SQLite and memory backends retain their response format.

## Explicit state transfer

Stop writers for the selected source authority before the final export, and keep
the original database protected for rollback. This transfers one complete source;
it does not merge independent authorities. The bundle contains all five tables,
including approval/poll tokens, sessions, denial state, original timestamps and
audit records. Treat it as secret state: export uses exclusive creation with mode
`0600`; do not commit it or print its contents.

```sh
python tools/state_transfer.py sqlite-export --source-sqlite source.sqlite3 --bundle state.json
# Supply the target connection through KBEAM_AUTH_POSTGRES_DSN.
python tools/state_transfer.py import --bundle state.json --expected-sha256 EXPECTED_DIGEST
python tools/state_transfer.py export --bundle target-state.json
```

The reported SHA-256 is over the canonical bundle, rather than its formatted
file. Import validates that digest, requires all five target tables to be empty,
and checks a complete roundtrip inside the transaction. Source SQLite is opened
read-only, including support for the previous ticket schema without
`failure_reason`. Target constructors retain their existing schema migration.
There is no overwrite, reconciliation or automatic cutover.

Before rollback, stop target writers and export its current state. The explicit
rollback command only clears the five tables if their current digest still
matches the expected complete state:

```sh
python tools/state_transfer.py rollback --expected-sha256 EXPECTED_DIGEST \
  --confirmation 'ROLL BACK QUIESCED AUTH STATE'
```

If the digest differs, preserve both states and resolve the cutover decision
before retrying. Restore routing to the protected, still quiesced original only
after checking that no accepted target changes would be lost. No command silently
replaces a nonempty target.

## Verification

The shared-runtime tests accept `KBEAM_AUTH_TEST_CLUSTER_DSN` and
`KBEAM_AUTH_TEST_PGDATA` only for an explicitly owned disposable PostgreSQL cluster
with the synthetic `auth_synthetic` role and a `127.0.0.1` listener. Each test
creates and removes its own uniquely named database. Run them with the normal
repository CI checks; they are skipped when that explicit test cluster is absent.
