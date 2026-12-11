import { randomUUID } from "node:crypto";
import { Pool, type PoolClient } from "pg";
import { z } from "zod";
import { codeDigest, generateCode } from "./auth.js";

export function databasePool(variable: "IDENTITY_DATABASE_URL" | "IDENTITY_OPERATOR_DATABASE_URL") {
  const connectionString = process.env[variable];
  if (!connectionString) throw new Error(`Missing ${variable}`);
  const pool = new Pool({ connectionString, max: 8, connectionTimeoutMillis: 3000, statement_timeout: 4000,
    idle_in_transaction_session_timeout: 5000 });
  pool.on("error", () => process.stderr.write("Identity database connection closed\n"));
  return pool;
}

const assignmentId = z.number().int().min(1).max(2147483647);
const staffIdSchema = z.uuid();
async function transaction<T>(pool: Pool, work: (client: PoolClient) => Promise<T>): Promise<T> {
  const client = await pool.connect();
  let releaseWithError = false;
  try {
    await client.query("BEGIN");
    const result = await work(client);
    await client.query("COMMIT");
    return result;
  } catch (error) {
    try { await client.query("ROLLBACK"); } catch { releaseWithError = true; }
    throw error;
  } finally {
    client.release(releaseWithError);
  }
}

async function issue(client: PoolClient, staffId: string) {
  const code = generateCode();
  const { rows } = await client.query<{expiresAt: Date}>(`
    INSERT INTO access_code (id, "staffId", "expiresAt")
    VALUES ($1, $2, clock_timestamp() + interval '15 minutes') RETURNING "expiresAt"
  `, [codeDigest(code), staffId]);
  return { staffId, code, expiresAt: rows[0]?.expiresAt };
}

export function createStaff(pool: Pool, roleId: number, locationId: number) {
  assignmentId.parse(roleId);
  assignmentId.parse(locationId);
  return transaction(pool, async client => {
    const staffId = randomUUID();
    await client.query("INSERT INTO staff_role (id) VALUES ($1) ON CONFLICT DO NOTHING", [roleId]);
    await client.query("INSERT INTO staff_location (id) VALUES ($1) ON CONFLICT DO NOTHING", [locationId]);
    // Better Auth requires a unique email. No real email is collected or used to authenticate.
    await client.query(`INSERT INTO staff (id, name, email, "roleId", "locationId")
      VALUES ($1, 'Staff', $2, $3, $4)`, [staffId, `${staffId}@staff.invalid`, roleId, locationId]);
    return issue(client, staffId);
  });
}

export function changeAccess(pool: Pool, operation: "reissue" | "disable" | "revoke", staffId: string) {
  staffIdSchema.parse(staffId);
  return transaction(pool, async client => {
    const locked = await client.query("SELECT id FROM staff WHERE id=$1 AND active FOR NO KEY UPDATE", [staffId]);
    if (!locked.rowCount) throw new Error("Active staff member required");
    // Redemption locks this same code row before inserting a session. Its commit orders revocation.
    await client.query('DELETE FROM access_code WHERE "staffId"=$1', [staffId]);
    await client.query('DELETE FROM session WHERE "userId"=$1', [staffId]);
    if (operation === "reissue") return issue(client, staffId);
    if (operation === "disable") await client.query(
      'UPDATE staff SET active=false, "updatedAt"=clock_timestamp() WHERE id=$1', [staffId]);
    return { staffId };
  });
}

export async function prune(pool: Pool) {
  return transaction(pool, async client => {
    const codes = await client.query('DELETE FROM access_code WHERE "expiresAt" <= now()');
    const sessions = await client.query('DELETE FROM session WHERE "expiresAt" <= now()');
    return { expiredCodes: codes.rowCount, expiredSessions: sessions.rowCount };
  });
}
