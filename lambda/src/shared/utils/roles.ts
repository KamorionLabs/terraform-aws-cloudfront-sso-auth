import { config } from '../config';

/**
 * Per-host authorization (host_roles): the IdP application roles a user needs
 * to get a session on a host. Hosts not listed accept any user the IdP signs
 * in, as without host_roles.
 *
 * Only in per-host session mode, where the cookie is host-only: the role is
 * checked once, when the ACS issues the session, and the session token of a
 * listed host is bound to it (token.ts), so that a session of one host is
 * worthless on another.
 */

function normalise(host: string): string {
  return host.toLowerCase().replace(/\.$/, '');
}

/**
 * Roles required on a host, or undefined when the host is not listed.
 */
export function requiredRoles(host: string): string[] | undefined {
  const roles = config.hostRoles[normalise(host)];
  return Array.isArray(roles) ? roles : undefined;
}

/**
 * The host a session token is bound to: the host itself when listed in
 * host_roles, undefined otherwise (unbound token, as before host_roles).
 */
export function boundHost(host: string): string | undefined {
  return requiredRoles(host) ? normalise(host) : undefined;
}

/**
 * Role values of a SAML assertion, from the attribute named roleClaim as
 * samlify extracts it: a string for a single value, an array for several.
 */
export function rolesFromAttributes(attributes: unknown, claim: string): string[] {
  if (!attributes || typeof attributes !== 'object') {
    return [];
  }
  const value = (attributes as Record<string, unknown>)[claim];
  const values = Array.isArray(value) ? value : [value];
  return values.filter((role): role is string => typeof role === 'string' && role !== '');
}

/**
 * Whether a user holding roles may get a session on host.
 */
export function isAuthorized(host: string, roles: string[]): boolean {
  const required = requiredRoles(host);
  return !required || required.some((role) => roles.includes(role));
}
