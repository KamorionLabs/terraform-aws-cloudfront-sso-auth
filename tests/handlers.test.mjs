/**
 * Handler contract of the Lambda@Edge functions, called the way the nodejs24.x
 * runtime does: two arguments, the response is what the promise resolves to.
 * From Node.js 24, Lambda refuses to load a handler declaring a third argument
 * (callback).
 *
 *     cd lambda && npm run build && cd .. && node tests/handlers.test.mjs
 *
 * Covers a full sign-in: login, a signed SAML response from a test IdP posted
 * to the ACS, then the session it sets accepted by protect. Needs openssl.
 */

import { createRequire } from 'node:module';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import assert from 'node:assert/strict';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const require = createRequire(import.meta.url);
const dist = path.join(root, 'lambda/dist');

const HOST = 'app.example.com';
const IDP = 'https://idp.example.com';

function keyPair(name) {
  const dir = mkdtempSync(path.join(tmpdir(), 'sso-'));
  try {
    execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
      '-subj', `/CN=${name}`, '-keyout', `${dir}/key.pem`, '-out', `${dir}/cert.pem`], { stdio: 'ignore' });
    return { key: readFileSync(`${dir}/key.pem`, 'utf8'), cert: readFileSync(`${dir}/cert.pem`, 'utf8') };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

const bare = (pem) => pem.replace(/-----[^-]+-----|\s/g, '');
const idpKeys = keyPair('idp');
const spKeys = keyPair('sp');

// The handlers read the IdP metadata when they load: set it first.
const shared = require(path.join(dist, 'shared/config.js'));
shared.idpMetadata = `<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="${IDP}"><IDPSSODescriptor WantAuthnRequestsSigned="true" protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><KeyDescriptor use="signing"><KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#"><X509Data><X509Certificate>${bare(idpKeys.cert)}</X509Certificate></X509Data></KeyInfo></KeyDescriptor><SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="${IDP}/sso"/><SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="${IDP}/sso"/></IDPSSODescriptor></EntityDescriptor>`;
Object.assign(shared.secrets, {
  audience: 'test-audience', hmacKey: 'test-key', signingCert: spKeys.cert, signingPrivateKey: spKeys.key, signAuthnRequests: 'true',
});
Object.assign(shared.config, { cookieName: 'sso_auth', cookieDomain: '', authHost: '', hostRoles: {}, sessionDurationSeconds: 3600 });

const handlers = Object.fromEntries(['login', 'acs', 'metadata', 'protect']
  .map((name) => [name, require(path.join(dist, `handlers/${name}.js`)).handler]));

const event = (request) => ({
  Records: [{ cf: { request: { method: 'GET', uri: '/', querystring: '', ...request,
    headers: { host: [{ key: 'Host', value: HOST }], ...request.headers } } } }],
});
const call = async (name, request) => {
  const result = handlers[name](event(request), {});
  assert.ok(result instanceof Promise, `${name} returns a promise`);
  return result;
};
const post = (fields) => ({
  method: 'POST', uri: '/saml/acs',
  body: { encoding: 'base64', data: Buffer.from(new URLSearchParams(fields).toString()).toString('base64') },
});

console.log = () => {};
console.error = () => {};
let passed = 0;
const test = async (name, fn) => {
  await fn();
  passed += 1;
  console.info(`ok - ${name}`);
};

await test('no handler takes a callback', () => {
  for (const [name, handler] of Object.entries(handlers)) {
    assert.ok(handler.length < 3, name);
  }
});

await test('metadata: 200 with the ACS URL of the host', async () => {
  const response = await call('metadata', { uri: '/saml/metadata.xml' });
  assert.equal(response.status, '200');
  assert.match(response.body, new RegExp(`https://${HOST}/saml/acs`));
});

await test('login: 302 to the IdP', async () => {
  const response = await call('login', { uri: '/saml/login', querystring: 'relay=%2Fpage' });
  assert.equal(response.status, '302');
  assert.ok(response.headers.location[0].value.startsWith(`${IDP}/sso?SAMLRequest=`));
});

await test('host missing: login and protect 403, metadata 400', async () => {
  const headers = { host: undefined };
  assert.equal((await call('login', { headers })).status, '403');
  assert.equal((await call('protect', { headers })).status, '403');
  assert.equal((await call('metadata', { headers })).status, '400');
});

await test('acs: 400 on a GET, an empty body or an invalid SAML response', async () => {
  assert.equal((await call('acs', { uri: '/saml/acs' })).status, '400');
  assert.equal((await call('acs', { method: 'POST', uri: '/saml/acs' })).status, '400');
  assert.equal((await call('acs', post({ SAMLResponse: 'bm90IHNhbWw=' }))).status, '400');
});

const samlify = require(path.join(dist, 'node_modules/samlify'));

async function samlResponse(notOnOrAfter, keys = idpKeys) {
  const template = samlify.SamlLib.defaultLoginResponseTemplate;
  const idp = samlify.IdentityProvider({
    metadata: shared.idpMetadata.replace(bare(idpKeys.cert), bare(keys.cert)),
    privateKey: keys.key,
    loginResponseTemplate: { context: template.context, attributes: [] },
  });
  const sp = samlify.ServiceProvider({ metadata: shared.spMetadata(HOST) });
  const now = new Date().toISOString();
  const { context } = await idp.createLoginResponse(sp, {}, 'post', {}, (xml) => ({
    id: '_response',
    context: samlify.SamlLib.replaceTagsByValue(xml, {
      ID: '_response', AssertionID: '_assertion', Destination: `https://${HOST}/saml/acs`,
      Audience: 'test-audience', EntityID: 'test-audience', SubjectRecipient: `https://${HOST}/saml/acs`,
      AssertionConsumerServiceURL: `https://${HOST}/saml/acs`, Issuer: IDP, IssueInstant: now,
      StatusCode: 'urn:oasis:names:tc:SAML:2.0:status:Success',
      ConditionsNotBefore: now, ConditionsNotOnOrAfter: notOnOrAfter,
      SubjectConfirmationDataNotOnOrAfter: notOnOrAfter,
      NameIDFormat: 'urn:oasis:names:tc:SAML:2.0:nameid-format:transient', NameID: 'user@example.com',
      InResponseTo: '_request', AuthnStatement: '', AttributeStatement: '',
    }),
  }));
  return context;
}
const inMinutes = (n) => new Date(Date.now() + n * 60000).toISOString();

await test('acs: a signed response opens a session that protect accepts', async () => {
  const response = await call('acs', post({ SAMLResponse: await samlResponse(inMinutes(5)), RelayState: '/page?a=1' }));
  assert.equal(response.status, '302');
  assert.match(response.headers.location[0].value, /\/page\?a=1$/);
  const cookie = response.headers['set-cookie'][0].value.split(';')[0];
  assert.match(cookie, /^sso_auth=v1\./);

  const request = await call('protect', { uri: '/page', headers: { cookie: [{ key: 'Cookie', value: cookie }] } });
  assert.equal(request.uri, '/page');
  assert.equal(request.headers['x-sso-user-email'][0].value, 'user@example.com');
});

await test('acs: 400 on an expired response or one signed by another key', async () => {
  assert.equal((await call('acs', post({ SAMLResponse: await samlResponse(inMinutes(-5)) }))).status, '400');
  assert.equal((await call('acs', post({ SAMLResponse: await samlResponse(inMinutes(5), keyPair('other')) }))).status, '400');
});

await test('protect: 307 without a session, static asset forwarded', async () => {
  const response = await call('protect', { uri: '/page' });
  assert.equal(response.status, '307');
  assert.ok(response.headers.location[0].value.startsWith(`${IDP}/sso?SAMLRequest=`));
  assert.equal((await call('protect', { uri: '/logo.png' })).uri, '/logo.png');
});

console.info(`\n${passed} tests passed`);
