import { identityServers } from "./http.js";
import { databasePool } from "./store.js";

function port(name: string, fallback: number) {
  const value = Number(process.env[name] ?? fallback);
  if (!Number.isInteger(value) || value < 1 || value > 65535) throw new Error(`Invalid ${name}`);
  return value;
}
const pool = databasePool("IDENTITY_DATABASE_URL");
const { publicServer, privateServer } = identityServers(pool, process.env.BETTER_AUTH_SECRET ?? "", process.env.IDENTITY_INTERNAL_KEY ?? "");
// Production TLS or a private authenticated overlay terminates on the same host. Both listeners stay on loopback.
publicServer.listen(port("IDENTITY_PORT", 4102), "127.0.0.1");
privateServer.listen(port("IDENTITY_PRIVATE_PORT", 4101), "127.0.0.1");

function stop() {
  publicServer.close();
  privateServer.close();
  void pool.end();
}
process.once("SIGINT", stop);
process.once("SIGTERM", stop);
