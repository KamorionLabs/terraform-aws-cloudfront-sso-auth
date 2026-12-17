/**
 * Per-host authorization (host_roles) of the Lambda handlers: roles read from
 * the assertion, authorization per host, and session tokens bound to their host.
 *
 *     cd lambda && npm run build && cd .. && node tests/host-roles.test.mjs
 *
 * Runs against the built modules; config and secrets are set at runtime.
 */

import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import assert from 'node:assert/strict';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const require = createRequire(import.meta.url);

const { config, secrets } = require(path.join(root, 'lambda/dist/shared/config.js'));
const roles = require(path.join(root, 'lambda/dist/shared/utils/roles.js'));
const token = require(path.join(root, 'lambda/dist/shared/utils/token.js'));

const ROLE_CLAIM = 'http://schemas.microsoft.com/ws/2008/06/identity/claims/role';

Object.assign(secrets, { audience: 'https://a.example.com/saml/metadata.xml', hmacKey: 'test-key' });
Object.assign(config, {
  cookieDomain: '',
  authHost: '',
  roleClaim: ROLE_CLAIM,
  hostRoles: {
    'a.example.com': ['app-a'],
    'b.example.com': ['app-b', 'admin'],
  },
});

let passed = 0;
const test = (name, fn) => {
  fn();
  passed += 1;
  console.log(`ok - ${name}`);
};

const expiry = Math.floor(Date.now() / 1000) + 3600;

test('roles: one value, several values, missing or malformed attributes', () => {
  assert.deepEqual(roles.rolesFromAttributes({ [ROLE_CLAIM]: 'app-a' }, ROLE_CLAIM), ['app-a']);
  assert.deepEqual(roles.rolesFromAttributes({ [ROLE_CLAIM]: ['app-a', 'app-b'] }, ROLE_CLAIM), ['app-a', 'app-b']);
  assert.deepEqual(roles.rolesFromAttributes({ other: 'app-a' }, ROLE_CLAIM), []);
  assert.deepEqual(roles.rolesFromAttributes(undefined, ROLE_CLAIM), []);
  assert.deepEqual(roles.rolesFromAttributes({ [ROLE_CLAIM]: [42, '', 'app-a'] }, ROLE_CLAIM), ['app-a']);
});

test('authorization: a listed host needs one of its roles', () => {
  assert.equal(roles.isAuthorized('a.example.com', ['app-a']), true);
  assert.equal(roles.isAuthorized('a.example.com', ['app-b']), false);
  assert.equal(roles.isAuthorized('a.example.com', []), false);
  assert.equal(roles.isAuthorized('b.example.com', ['admin']), true);
  assert.equal(roles.isAuthorized('A.Example.com.', ['app-a']), true);
});

test('authorization: a host not listed accepts any signed-in user', () => {
  assert.equal(roles.isAuthorized('c.example.com', []), true);
  assert.equal(roles.boundHost('c.example.com'), undefined);
});

test('tokens: a bound token is valid on its host only', () => {
  const t = token.signToken('user@example.com', expiry, roles.boundHost('a.example.com'));
  assert.equal(token.verifyToken(t, roles.boundHost('a.example.com'))?.userEmail, 'user@example.com');
  assert.equal(token.verifyToken(t, roles.boundHost('b.example.com')), null);
  assert.equal(token.verifyToken(t, roles.boundHost('c.example.com')), null);
  assert.equal(token.verifyToken(t), null);
});

test('tokens: an unbound token is refused on a listed host, accepted elsewhere', () => {
  const t = token.signToken('user@example.com', expiry);
  assert.equal(token.verifyToken(t, roles.boundHost('a.example.com')), null);
  assert.equal(token.verifyToken(t, roles.boundHost('c.example.com'))?.userEmail, 'user@example.com');
});

test('tokens: without host_roles, tokens are unchanged (v1, unbound)', () => {
  const saved = config.hostRoles;
  config.hostRoles = {};
  try {
    const t = token.signToken('user@example.com', expiry, roles.boundHost('a.example.com'));
    assert.match(t, /^v1\.[0-9]+\.[0-9a-f]+\.[0-9a-f]{64}$/);
    assert.equal(token.verifyToken(t)?.userEmail, 'user@example.com');
  } finally {
    config.hostRoles = saved;
  }
});

console.log(`\n${passed} tests passed`);
