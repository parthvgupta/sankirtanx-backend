import { createHash, timingSafeEqual } from "node:crypto";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import type { Pool } from "pg";
import { codeInput, makeAuth } from "./auth.js";

function respond(res: ServerResponse, status: number, value?: object) {
  res.writeHead(status, { "Cache-Control": "no-store", "Content-Type": "application/json", "X-Content-Type-Options": "nosniff" });
  res.end(value === undefined ? undefined : JSON.stringify(value));
}
async function readJSON(req: IncomingMessage): Promise<unknown> {
  let size = 0;
  const chunks: Buffer[] = [];
  for await (const chunk of req.iterator({ destroyOnReturn: false })) {
    if (!(chunk instanceof Buffer)) return null;
    size += chunk.length;
    if (size > 1024) { req.resume(); return null; }
    chunks.push(chunk);
  }
  try { return JSON.parse(Buffer.concat(chunks).toString("utf8")); } catch { return null; }
}
async function incrementBucket(pool: Pool, key: string, max: number) {
  const result = await pool.query(`
    INSERT INTO sign_in_window (bucket, until_at, hits) VALUES ($1, now() + interval '1 minute', 1)
    ON CONFLICT (bucket) DO UPDATE SET
      until_at = CASE WHEN sign_in_window.until_at <= now() THEN excluded.until_at ELSE sign_in_window.until_at END,
      hits = CASE WHEN sign_in_window.until_at <= now() THEN 1 ELSE sign_in_window.hits + 1 END
    WHERE sign_in_window.until_at <= now() OR sign_in_window.hits < $2
  `, [key, max]);
  return result.rowCount === 1;
}

export function identityServers(pool: Pool, secret: string, internalKey: string) {
  if (Buffer.byteLength(secret) < 32 || Buffer.byteLength(internalKey) < 32 || secret === internalKey) {
    throw new Error("Independent identity signing and internal service secrets of at least 32 bytes are required");
  }
  const auth = makeAuth(pool, secret);
  const keyHash = createHash("sha256").update(internalKey).digest();
  const route = (privateOnly: boolean) => async (req: IncomingMessage, res: ServerResponse) => {
    try {
      const path = req.url;
      if (req.method !== "POST" || (privateOnly ? path !== "/internal/session/validate" :
          path !== "/auth/access-code" && path !== "/auth/sign-out")) return respond(res, 404);
      if (privateOnly) {
        const key = req.headers["x-internal-key"];
        if (typeof key !== "string" || !timingSafeEqual(keyHash, createHash("sha256").update(key).digest())) {
          return respond(res, 403);
        }
      }
      if (path === "/auth/access-code") {
        // Trust only the socket peer. Forwarding headers supplied over public ingress are untrusted.
        if (!await incrementBucket(pool, "global", 240)) return respond(res, 429);
        const peer = createHash("sha256").update(req.socket.remoteAddress ?? "unknown").digest("hex");
        await pool.query("DELETE FROM sign_in_window WHERE bucket <> 'global' AND until_at < now()");
        if (!await incrementBucket(pool, peer, 20)) return respond(res, 429);
        if (req.headers["content-type"]?.split(";")[0]?.toLowerCase() !== "application/json") return respond(res, 415);
        const code = codeInput.safeParse(await readJSON(req));
        if (!code.success) return respond(res, 401);
        const result = await auth.api.redeemStaffCode({ body: code.data, asResponse: true });
        if (result.status === 401) return respond(res, 401);
        const token = result.headers.get("set-auth-token");
        if (!result.ok || !token) return respond(res, 503);
        return respond(res, 200, { token });
      }
      const authorization = req.headers.authorization;
      if (!authorization || !/^Bearer [^\s,]{1,512}$/i.test(authorization)) return respond(res, 401);
      const session = await auth.api.getSession({ headers: new Headers({ authorization }) });
      if (!session?.user.active) return respond(res, 401);
      if (privateOnly) {
        return respond(res, 200, { staffId: session.user.id, roleId: session.user.roleId, locationId: session.user.locationId });
      }
      // Better Auth's generic signOut treats database deletion errors as success. Confirm our deletion.
      await pool.query("DELETE FROM session WHERE id=$1", [session.session.id]);
      respond(res, 204);
    } catch {
      respond(res, 503);
    }
  };
  const listener = (isPrivate: boolean) => createServer({
    maxHeaderSize: 8192, headersTimeout: 5000, requestTimeout: 8000, keepAliveTimeout: 3000,
  }, route(isPrivate));
  return { publicServer: listener(false), privateServer: listener(true) };
}
