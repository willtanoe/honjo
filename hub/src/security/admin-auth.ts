import { timingSafeEqual } from "node:crypto";
import type { IncomingMessage } from "node:http";

export interface VerifiedAdminIdentity {
  readonly adminId: string;
}

// Constant-time token verification isolating /api/admin/* from mTLS agent credentials.
export function authenticateAdminRequest(
  req: IncomingMessage,
  expectedToken: string,
  adminId = "ops-admin",
): VerifiedAdminIdentity | null {
  if (!expectedToken || expectedToken.length < 16) {
    return null;
  }

  const authHeader = req.headers["authorization"];
  let supplied: string | null = null;
  if (typeof authHeader === "string" && authHeader.startsWith("Bearer ")) {
    supplied = authHeader.slice("Bearer ".length).trim();
  }

  if (!supplied) {
    return null;
  }

  const expectedBuf = Buffer.from(expectedToken, "utf8");
  const suppliedBuf = Buffer.from(supplied, "utf8");
  if (expectedBuf.length !== suppliedBuf.length) {
    return null;
  }

  if (!timingSafeEqual(expectedBuf, suppliedBuf)) {
    return null;
  }

  return { adminId };
}
