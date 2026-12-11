# SankirtanX staff authentication

This is the first working slice of the internal staff app. An operator creates a staff member with numeric role and location IDs and issues a one-time access code. Staff enter the code in the [native app](https://github.com/parthvgupta/sankirtanx-frontend). The staff member can see their current assignment and sign out. Role numbers have no implied rank or donor permissions.

## Start on a development machine

Use macOS or Linux, a non-root account, Python 3.9+, Node 24 LTS with npm, PostgreSQL 15+ command-line tools (including `initdb` and `pg_ctl`), Caddy 2 and Go with the toolchain specified in [core/go.mod](core/go.mod). Put their binaries on PATH. The verified Caddy release is 2.11.9. Local development runs the same Go/Encore SDK handler as the app service and needs no cloud account.

```sh
git clone https://github.com/parthvgupta/sankirtanx-backend.git
cd sankirtanx-backend
(cd identity && npm ci --no-audit --no-fund)
python3 dev/local.py start
```

When the API is ready on port 4100, run this in a second terminal in the same checkout. Replace the two example numbers with the role and location you intend to assign.

```sh
python3 dev/local.py create 3 2
```

The terminal displays the staff ID, a single-use code and its expiry. Deliver the code privately to the intended person. Codes expire after 15 minutes. Keep the staff ID for recovery. Open the native app, enter the code and check the assignment. After sign-out, issue a fresh code for the same staff ID. Reissuing also revokes previous sessions.

```sh
python3 dev/local.py reissue STAFF_UUID
python3 dev/local.py revoke STAFF_UUID
python3 dev/local.py disable STAFF_UUID
```

Ctrl+C in the first terminal stops the local stack. The next start reuses the database and signing keys under the gitignored, owner-only `.local/` directory. This checkout's private Unix socket trusts the developer's OS account. All HTTP listeners are bound to loopback. For a physical phone use a deliberately configured HTTPS development ingress. The [frontend quickstart](https://github.com/parthvgupta/sankirtanx-frontend#readme) covers Android emulator and iOS simulator setup.

## Request flow

| Request | Destination | Result |
| --- | --- | --- |
| POST /auth/access-code | Better Auth, TypeScript | Exchanges the assigned, unexpired code for a signed session credential once |
| GET /auth/me | Go running the Encore SDK | Calls the private identity validator on every request and returns the current staff ID, role and location |
| POST /auth/sign-out | Better Auth identity service | Deletes the session in PostgreSQL before acknowledging logout |

Caddy supplies one local entry point. The identity service keeps separate public and private listeners. Only the three routes above are exposed through Caddy. The private validator requires a separate service credential. The core process has no database credentials. The [identity README](identity/README.md) covers the PostgreSQL schema, grants, audit events, session expiry, rate limits and operator permissions.

## Check a change

```sh
(cd identity && npm run typecheck && npm run lint && npm test)
(cd core && go test -race ./... && go vet ./...)
```

The identity tests create and remove their own PostgreSQL cluster. The Go tests exercise HTTP authorization, revocation and validator failure. This slice carries only staff identity and assignment. Sessions are bearer credentials. Approved-device enrollment, device-key proof and production hosting are separate release work before handling donor data.
