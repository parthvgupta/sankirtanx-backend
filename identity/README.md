# Staff identity

An operator assigns the staff member one numeric role and one location. Their names may be filled in later. A 26-character, 130-bit access code opens one native sign-in session. Codes expire after 15 minutes. A signed opaque bearer lasts seven days from sign-in and is checked against PostgreSQL on each validation. Someone who obtains an unused code can redeem it; someone who obtains a signed bearer can reuse it until expiration or revocation. Device binding and independent donor-vault approval belong to later work. This service handles staff identity only.

## Run locally

Use Node 22.13 or later and a dedicated PostgreSQL database. Run from the identity directory.

1. Install and compile with `npm ci --ignore-scripts` and `npm run build`.
2. Create an empty identity database and separate login roles for the web runtime and operator. Use the database owner or migration login for the two migration commands below. Use a local Unix socket, loopback for local development, or a TLS-verifying connection. Keep credentials in a local secret store or the shell's environment.
3. Set `IDENTITY_DATABASE_URL` to the runtime connection string. Set independently generated `BETTER_AUTH_SECRET` and `IDENTITY_INTERNAL_KEY` (at least 32 random bytes each, e.g. `openssl rand -hex 32`). Only the private validator's client receives the internal key. Start with `npm start`.
4. From a private terminal using the operator credential, set `IDENTITY_OPERATOR_DATABASE_URL` and run `npm run operator -- create 1 2` for role 1 at location 2. The command displays the staff ID, code and expiry once. Deliver the code to the intended staff member through an identity-verified independent channel. Enter it in the native app. The CLI refuses to emit codes into pipes and redirected logs.

```sh
psql -X -d "$MIGRATION_DATABASE_URL" -f migrations/001_identity.sql
psql -X -d "$MIGRATION_DATABASE_URL" -v runtime_role=sx_identity_runtime -v operator_role=sx_identity_operator -f migrations/grants.sql
```

The initial migration is transactional and intended for a new database. The two login roles must already exist and must have no additional rights or memberships in privileged roles. The runtime can consume codes and manage sessions. The operator can assign new identities, issue replacement codes, disable staff and revoke sessions. Neither login should own tables. UUID-based addresses in the reserved `.invalid` domain satisfy Better Auth's database contract; no staff email is collected.

## Endpoints and operation

| Listener | Request | Result |
| --- | --- | --- |
| Public interface, 127.0.0.1:4102 | `POST /auth/access-code`, JSON `{"code":"…"}` | `200 {"token":"…"}`, `401` invalid, used or expired, `429` throttled |
| Public interface | `POST /auth/sign-out`, `Authorization: Bearer <token>` | `204` after durable deletion, `401` if no longer valid |
| Private interface, 127.0.0.1:4101 | `POST /internal/session/validate`, bearer token and `X-Internal-Key` | `200 {"staffId":"…","roleId":1,"locationId":2}`, `401` invalid bearer, `403` invalid service key |

Set `IDENTITY_PORT` and `IDENTITY_PRIVATE_PORT` to override listener ports. Only the public interface may be routed through external ingress. Provide TLS to the phone and an authenticated encrypted channel to the private listener for a multi-host deployment. Better Auth's public route handler is never mounted. The service ignores browser cookies and forwarded IP headers. The code-redemption limiter permits 20 attempts per minute per socket peer and 240 across peers. Staff behind one reverse proxy share that peer allowance. These are initial defaults to measure at rollout.

After confirming the person's identity, run `npm run operator -- reissue STAFF_UUID` to invalidate previous codes and sessions and issue a replacement. Use `revoke STAFF_UUID` to discard all sessions and unused codes, or `disable STAFF_UUID` for offboarding. Run `prune` periodically to delete expired sessions and codes. The audit table records staff creation, disablement, code issuance and session creation/removal without credential values. The service returns generic errors with `Cache-Control: no-store` and keeps signing keys, bearer values, and code plaintext out of logs.

## Verification

Run `npm run typecheck`, `npm run lint` and `npm test`. Tests create a short-lived PostgreSQL cluster with an isolated Unix socket and restricted logins. Install `initdb`, `pg_ctl` and `psql` and run the tests as a non-root user. No existing database is contacted. Coverage includes concurrent redemption, reissue, expiry, authorization, admin privilege separation, database write failure, logout and rate limiting.

The sign-in extension uses Better Auth's transactional adapter and signed bearer support. Account and verification tables retain the standard Better Auth shape for the pinned release. Recheck migrations and bearer signing when upgrading. [Better Auth plugins](https://better-auth.com/docs/concepts/plugins) · [Bearer authentication](https://better-auth.com/docs/plugins/bearer) · [PostgreSQL adapter](https://better-auth.com/docs/adapters/postgresql) · [Session management](https://better-auth.com/docs/concepts/session-management)
