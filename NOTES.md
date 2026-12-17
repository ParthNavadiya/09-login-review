# Production pull request review

**Request changes on the original module.** The patch addresses the in-module release blockers. Production rollout still requires the database and endpoint checks below.

| Severity | Finding in the original code | Resolution |
| --- | --- | --- |
| Critical | `findByEmail` embeds the caller’s email directly in SQL. Both login and signup use it, so untrusted input can alter a credential lookup. | Bind the email as a query parameter. Regression coverage exercises an address containing an apostrophe and checks the SQL and arguments independently. |
| High | New passwords are stored as fast, unsalted SHA-256. The fixture also contains legacy hashes in this format, so replacing verification outright would interrupt existing logins. | Use per-password salts and asynchronous scrypt for new hashes. Upgrade a legacy hash only after its password verifies. Guard that write with the original hash so a concurrent password reset wins. |
| High | Signup performs a separate existence check and insert. Concurrent requests can both pass the check, producing duplicates or a database error depending on the schema. | Use a unique database index and a single insert with conflict handling. The second signup receives the existing duplicate-signup error. |
| High | An exact-case lookup fragments account identity if email addresses are treated as case-insensitive. The fixture contains mixed-case stored addresses. Applying that policy to live data without a collision audit could make distinct legacy accounts ambiguous. | Match with PostgreSQL `lower(email)` and preserve the stored address. Refuse ambiguous rows. Resolve collisions account by account before creating the index. |
| High | The supplied module has no attempt throttling, and the HTTP layer is absent from the checkout. Password guessing and resource exhaustion from password hashing must be handled at the service boundary. | Verify shared throttling and request-size limits on login and signup before release. |
| Medium | Login exposes distinct errors for unknown accounts and bad passwords. Early returns also distinguish those paths by the work they do. | Use one credential error and perform scrypt on each normal failed credential path. Verify uniform status and response shape at the HTTP boundary. Duplicate signup still identifies an existing address if the caller exposes that service error publicly. |
| Medium | Signup accepts any non-empty password. | Require at least 15 characters and cap new passwords at 1,024 UTF-8 bytes. The new signup policy is independent of legacy login validation. |

## Deployment checks

1. Confirm PostgreSQL schema, collation, and permissions. Check for addresses that would compare equal using the new matching rule.

   ```sql
   SELECT lower(email) AS email_key, count(*) AS accounts
   FROM users
   GROUP BY lower(email)
   HAVING count(*) > 1;
   ```

   Investigate each collision with the account owners or existing ownership records. Build the index after resolving collisions. Verify that it is valid before routing traffic to the new code.
2. Run [001_auth.sql](migrations/001_auth.sql) against staging first. The column must accept the 107-character scrypt encoding. Schedule the column alteration around its lock requirements. Run the concurrent index creation outside a transaction.
3. Check login, signup, and password reset against staging with a copy of the production schema. Coordinate deployment across all credential readers and writers. Once any row contains a scrypt hash, roll back only to a build that understands both formats.
4. Verify shared throttling, request body limits, and public error mapping. Measure scrypt throughput and memory use under expected concurrency. Track remaining legacy hashes and use the password reset flow to retire hashes for accounts that do not sign in.

## Verification

Run `npm test` and `./node_modules/.bin/tsc --noEmit`. The test fake covers query arguments, case-insensitive identity, atomic signup conflict handling, password storage, legacy upgrades, and reset races.

The opt-in integration test uses a temporary schema on a local PostgreSQL server. It requires `psql` 16+ and permission to create a schema in the chosen test database. It defaults to `localhost` and the `postgres` database. Use the usual `PGHOST`, `PGPORT`, `PGUSER`, and `PGDATABASE` settings to point it to an existing local test server, or set `PSQL` to the full path to the client.

```sh
AUTH_TEST_POSTGRES=1 npm test -- scripts/postgres.test.mjs
```

The integration test loads the five sample rows as provided and checks that the schema migration preserves every field. The fixture supplies hashes only, so the test then assigns known legacy test passwords to the rows in the temporary schema to check login and hash upgrades. It also races three case variants of one signup using separate PostgreSQL sessions. The runner stopped at startup in this workspace because `psql` was unavailable. PostgreSQL verification is pending.
