import { createHash, randomBytes } from "node:crypto";
import { getCurrentAdapter, runWithTransaction } from "@better-auth/core/context";
import { betterAuth, type BetterAuthPlugin } from "better-auth";
import { APIError, createAuthEndpoint } from "better-auth/api";
import { setSessionCookie } from "better-auth/cookies";
import { bearer } from "better-auth/plugins";
import type { Pool } from "pg";
import { z } from "zod";

const alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
export function generateCode(): string {
  return Array.from(randomBytes(26), value => alphabet.charAt(value & 31)).join("");
}
export function codeDigest(code: string): string {
  return createHash("sha256").update(code).digest("hex");
}
export const codeInput = z.strictObject({
  code: z.string().max(80).transform(value => value.replace(/[ -]/g, "").toUpperCase())
    .pipe(z.string().regex(/^[0-9A-HJKMNP-TV-Z]{26}$/)),
});

const accessCodes = {
  id: "staff-access-codes",
  schema: {
    accessCode: { modelName: "access_code", fields: {
      staffId: { type: "string", required: true },
      expiresAt: { type: "date", required: true },
    } },
  },
  endpoints: {
    redeemStaffCode: createAuthEndpoint("/staff-code", { method: "POST", body: codeInput }, async ctx => {
      const result = await runWithTransaction(ctx.context.adapter, async () => {
        const tx = await getCurrentAdapter(ctx.context.adapter);
        // The digest is the primary key. Reissuing a code creates a different row.
        const code = await tx.consumeOne<{staffId: string; expiresAt: Date}>({
          model: "accessCode", where: [{ field: "id", value: codeDigest(ctx.body.code) }],
        });
        if (!code || code.expiresAt.getTime() <= Date.now()) throw new APIError("UNAUTHORIZED");
        const user = await ctx.context.internalAdapter.findUserById(code.staffId);
        if (!user || !("active" in user) || user.active !== true) throw new APIError("UNAUTHORIZED");
        const session = await ctx.context.internalAdapter.createSession(user.id);
        if (!session) throw new Error("Session creation failed");
        return { user, session };
      });
      await setSessionCookie(ctx, result);
      return ctx.json({ success: true });
    }),
  },
} satisfies BetterAuthPlugin;

export function makeAuth(pool: Pool, secret: string) {
  return betterAuth({
    appName: "SankirtanX",
    baseURL: "https://identity.invalid", // Internal API calls only. No Better Auth HTTP handler is mounted.
    secret, database: pool,
    telemetry: { enabled: false },
    experimental: { instrumentation: { enabled: false } },
    logger: { disabled: true },
    user: { modelName: "staff", additionalFields: {
      active: { type: "boolean", required: true, input: false },
      roleId: { type: "number", required: true, input: false },
      locationId: { type: "number", required: true, input: false },
    } },
    session: { expiresIn: 7 * 86400, disableSessionRefresh: true, cookieCache: { enabled: false } },
    emailAndPassword: { enabled: false },
    advanced: { useSecureCookies: true, ipAddress: { disableIpTracking: true } },
    plugins: [accessCodes, bearer({ requireSignature: true })],
  });
}
