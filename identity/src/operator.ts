import { createStaff, changeAccess, databasePool, prune } from "./store.js";

const [command, ...args] = process.argv.slice(2);
const pool = databasePool("IDENTITY_OPERATOR_DATABASE_URL");
try {
  let result: object;
  if ((command === "create" || command === "reissue") && !process.stdout.isTTY) {
    throw new Error("Issue access codes only in a private interactive terminal.");
  }
  if (command === "create" && args.length === 2 && args.every(value => /^[1-9]\d{0,9}$/.test(value))) {
    result = await createStaff(pool, Number(args[0]), Number(args[1]));
  } else if ((command === "reissue" || command === "disable" || command === "revoke") && args.length === 1 && args[0]) {
    result = await changeAccess(pool, command, args[0]);
  } else if (command === "prune" && args.length === 0) {
    result = await prune(pool);
  } else {
    throw new Error("Usage: operator create ROLE_ID LOCATION_ID | reissue STAFF_UUID | revoke STAFF_UUID | disable STAFF_UUID | prune");
  }
  process.stdout.write(`${JSON.stringify(result)}\n`);
} catch (error) {
  const known = error instanceof Error && /^(Issue access codes|Usage:|Active staff member required)/.test(error.message);
  process.stderr.write(`${known && error instanceof Error ? error.message : "Operator command failed; check input and database access."}\n`);
  process.exitCode = 1;
} finally {
  await pool.end();
}
