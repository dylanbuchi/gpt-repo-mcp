import { createHash, timingSafeEqual } from "node:crypto";

const BEARER_PATTERN = /^Bearer[ \t]+(.+)$/i;

export function normalizeMcpAuthToken(token: string | undefined): string | undefined {
  const trimmed = token?.trim();
  return trimmed ? trimmed : undefined;
}

export function isAuthorizedMcpBearer(authorizationHeader: string | undefined, expectedToken: string | undefined): boolean {
  const token = normalizeMcpAuthToken(expectedToken);
  if (!token) {
    return true;
  }

  const supplied = parseBearerToken(authorizationHeader);
  if (!supplied) {
    return false;
  }

  return constantTimeEqual(supplied, token);
}

function parseBearerToken(header: string | undefined): string | undefined {
  const match = header?.match(BEARER_PATTERN);
  return normalizeMcpAuthToken(match?.[1]);
}

function constantTimeEqual(left: string, right: string): boolean {
  const leftDigest = createHash("sha256").update(left).digest();
  const rightDigest = createHash("sha256").update(right).digest();
  return timingSafeEqual(leftDigest, rightDigest);
}
