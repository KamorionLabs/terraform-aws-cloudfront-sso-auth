import { createHmac } from 'node:crypto';
import { secrets } from '../config';

// Shared with functions/sso-check.js, which verifies the same token at the
// edge: v1.<expiry epoch seconds>.<hex utf-8 email>.<hex HMAC-SHA256>, the MAC
// covering "<audience>|v1.<expiry>.<email hex>". A token bound to a host
// (host_roles, roles.ts) covers "<audience>@<host>|v1.<expiry>.<email hex>"
// instead: same format, but valid on that host only, and never accepted by
// sso-check, which does not know host_roles.
const VERSION = 'v1';
const HEX = /^(?:[0-9a-f]{2})*$/;

export interface SessionDetails {
  expiresAt: number;
  userEmail: string;
}

function mac(body: string, host?: string): string {
  const scope = host ? `${secrets.audience}@${host}` : secrets.audience;
  return createHmac('sha256', secrets.hmacKey).update(`${scope}|${body}`).digest('hex');
}

function safeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

/**
 * Signed session token; bound to host when given (see boundHost in roles.ts).
 */
export function signToken(userEmail: string, expiresAt: number, host?: string): string {
  const body = `${VERSION}.${Math.floor(expiresAt)}.${Buffer.from(userEmail, 'utf8').toString('hex')}`;
  return `${body}.${mac(body, host)}`;
}

/**
 * Session details of a valid token, or null. host must be the one the token
 * was signed for: a bound token never verifies without it, nor elsewhere.
 */
export function verifyToken(token: string | undefined, host?: string): SessionDetails | null {
  if (!token || !secrets.hmacKey) {
    return null;
  }
  const parts = token.split('.');
  if (parts.length !== 4 || parts[0] !== VERSION || !/^[0-9]+$/.test(parts[1]) || !HEX.test(parts[2])) {
    return null;
  }
  const expiresAt = Number(parts[1]);
  if (expiresAt <= Math.floor(Date.now() / 1000)) {
    return null;
  }
  if (!safeEqual(mac(`${parts[0]}.${parts[1]}.${parts[2]}`, host), parts[3])) {
    return null;
  }
  return { expiresAt, userEmail: Buffer.from(parts[2], 'hex').toString('utf8') };
}

export function isValidAudience(audience: string | undefined): boolean {
  return audience === secrets.audience;
}
