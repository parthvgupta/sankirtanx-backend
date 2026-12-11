import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { once } from "node:events";
import { mkdtempSync, rmSync } from "node:fs";
import { join } from "node:path";
import { after, before, test } from "node:test";
import { Pool } from "pg";
import { identityServers } from "../dist/http.js";
import { createStaff, changeAccess } from "../dist/store.js";

const run = (bin, args) => execFileSync(bin, args, { stdio: ["ignore", "pipe", "pipe"] });
const fixture = mkdtempSync("/tmp/sx-identity-");
const dataDir = join(fixture, "db");
const internalKey = randomBytes(32).toString("hex");
const db = user => new Pool({ host: fixture, user, database: "postgres", max: 8 });
const root = db("test_owner"), operator = db("test_operator"), runtime = db("test_runtime");
let pub, priv, publicURL, privateURL, started = false;

before(async () => {
  run("initdb", ["-D", dataDir, "-U", "test_owner", "--auth-local=trust", "--auth-host=reject", "--no-locale", "--encoding=UTF8"]);
  run("pg_ctl", ["-D", dataDir, "-l", join(fixture, "postgres.log"), "-o", `-c listen_addresses='' -k ${fixture}`, "-w", "start"]);
  started = true;
  await root.query("CREATE ROLE test_operator LOGIN; CREATE ROLE test_runtime LOGIN");
  const base = ["-X", "-h", fixture, "-U", "test_owner", "-d", "postgres", "-v", "ON_ERROR_STOP=1"];
  run("psql", [...base, "-f", "migrations/001_identity.sql"]);
  run("psql", [...base, "-v", "runtime_role=test_runtime", "-v", "operator_role=test_operator", "-f", "migrations/grants.sql"]);
  const servers = identityServers(runtime, randomBytes(32).toString("hex"), internalKey);
  pub = servers.publicServer;
  priv = servers.privateServer;
  for (const server of [pub, priv]) {
    server.listen(0, "127.0.0.1");
    await once(server, "listening");
  }
  publicURL = `http://127.0.0.1:${pub.address().port}`;
  privateURL = `http://127.0.0.1:${priv.address().port}`;
});
after(async () => {
  for (const server of [pub, priv]) {
    if (server) await new Promise(resolve => server.close(resolve));
  }
  await Promise.all([runtime.end(), operator.end(), root.end()]);
  if (started) run("pg_ctl", ["-D", dataDir, "-m", "immediate", "-w", "stop"]);
  rmSync(fixture, { recursive: true, force: true });
});

const redeem = (code, extra = {}) => fetch(`${publicURL}/auth/access-code`, {
  method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ code, ...extra }),
});
const validate = (token, key = internalKey) => fetch(`${privateURL}/internal/session/validate`, {
  method: "POST", headers: { Authorization: `Bearer ${token}`, "X-Internal-Key": key },
});
const signOut = token => fetch(`${publicURL}/auth/sign-out`, { method: "POST", headers: { Authorization: `Bearer ${token}` } });
async function signIn(code) {
  const response = await redeem(code);
  assert.equal(response.status, 200);
  assert.equal(response.headers.get("set-cookie"), null);
  assert.equal(response.headers.get("cache-control"), "no-store");
  const { token } = await response.json();
  assert.equal(typeof token, "string");
  return token;
}

test("one code, one session; server assignment and private validator; sign out", async () => {
  const staff = await createStaff(operator, 6, 4);
  assert.equal((await redeem(staff.code, { roleId: 1 })).status, 401);
  const responses = await Promise.all([redeem(staff.code.toLowerCase()), redeem(staff.code)]);
  assert.deepEqual(responses.map(x => x.status).sort(), [200, 401]);
  const { token } = await responses.find(r => r.ok).json();
  assert.equal((await validate(token, "invalid")).status, 403);
  assert.equal((await fetch(`${publicURL}/internal/session/validate`, { method: "POST" })).status, 404);
  assert.equal((await fetch(`${publicURL}/api/auth/sign-up/email`, { method: "POST" })).status, 404);
  const validated = await validate(token);
  assert.equal(validated.status, 200);
  assert.equal(validated.headers.get("cache-control"), "no-store");
  assert.deepEqual(await validated.json(), { staffId: staff.staffId, roleId: 6, locationId: 4 });
  const raw = (await root.query("SELECT token FROM session")).rows[0].token;
  assert.equal((await validate(raw)).status, 401);
  assert.equal((await signOut(token)).status, 204);
  assert.equal((await validate(token)).status, 401);
});

test("reissue, expiration, recovery and disabling invalidate credentials", async () => {
  const staff = await createStaff(operator, 7, 12);
  const replacement = await changeAccess(operator, "reissue", staff.staffId);
  assert.equal((await redeem(staff.code)).status, 401);
  const token = await signIn(replacement.code);
  const next = await changeAccess(operator, "reissue", staff.staffId);
  assert.equal((await validate(token)).status, 401);
  await root.query('UPDATE access_code SET "expiresAt"=now()');
  assert.equal((await redeem(next.code)).status, 401);
  const fresh = await changeAccess(operator, "reissue", staff.staffId);
  const finalToken = await signIn(fresh.code);
  await changeAccess(operator, "disable", staff.staffId);
  assert.equal((await validate(finalToken)).status, 401);
  await assert.rejects(changeAccess(operator, "reissue", staff.staffId));
});

test("session creation rollbacks preserve code; signout acknowledges durable revocation", async () => {
  const staff = await createStaff(operator, 2, 3);
  await root.query("REVOKE INSERT ON session FROM test_runtime");
  try { assert.equal((await redeem(staff.code)).status, 503); } finally {
    await root.query("GRANT INSERT ON session TO test_runtime");
  }
  const token = await signIn(staff.code);
  await root.query("REVOKE DELETE ON session FROM test_runtime");
  try { assert.equal((await signOut(token)).status, 503); } finally {
    await root.query("GRANT DELETE ON session TO test_runtime");
  }
  assert.equal((await validate(token)).status, 200);
  await changeAccess(operator, "revoke", staff.staffId);
  assert.equal((await validate(token)).status, 401);
});

test("reissue concurrent with redemption leaves no old session", async () => {
  const staff = await createStaff(operator, 1, 2);
  const [response, fresh] = await Promise.all([redeem(staff.code), changeAccess(operator, "reissue", staff.staffId)]);
  assert.ok([200, 401].includes(response.status));
  if (response.ok) assert.equal((await validate((await response.json()).token)).status, 401);
  assert.equal((await validate(await signIn(fresh.code))).status, 200);
});

test("runtime cannot issue credentials, change assignments or erase evidence", async () => {
  await assert.rejects(runtime.query("UPDATE staff SET active = false"), { code: "42501" });
  await assert.rejects(runtime.query("UPDATE staff SET \"roleId\" = 1"), { code: "42501" });
  await assert.rejects(runtime.query("INSERT INTO access_code DEFAULT VALUES"), { code: "42501" });
  await assert.rejects(runtime.query("DELETE FROM staff_event"), { code: "42501" });
  assert.ok(Number((await root.query("SELECT count(*) FROM staff_event")).rows[0].count) > 0);
});

test("rate limiting is shared and survives instantiating a fresh listener", async () => {
  await root.query("TRUNCATE sign_in_window");
  for (let i = 0; i < 20; i++) assert.equal((await redeem("invalid")).status, 401);
  const fresh = identityServers(runtime, randomBytes(32).toString("hex"), internalKey).publicServer;
  fresh.listen(0, "127.0.0.1");
  await once(fresh, "listening");
  try {
    const blocked = await fetch(`http://127.0.0.1:${fresh.address().port}/auth/access-code`, {
      method: "POST", headers: { "Content-Type": "application/json", "X-Forwarded-For": "198.51.100.12" },
      body: JSON.stringify({ code: "invalid" }),
    });
    assert.equal(blocked.status, 429);
  } finally {
    await new Promise(resolve => fresh.close(resolve));
  }
});
