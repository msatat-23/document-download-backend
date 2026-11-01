const { test } = require('node:test');
const assert = require('node:assert/strict');
const { loadConfig } = require('../dist/config');
const base = { DATABASE_URL: 'postgresql://local/db', JWT_SECRET: 'a'.repeat(48), SWAGGER_USERNAME: 'docs', SWAGGER_PASSWORD: 'long-test-password' };

test('cookie and production configuration rejects unsafe settings', () => {
  const local = loadConfig(base);
  assert.equal(local.sameSite, 'lax');
  assert.equal(local.secure, false);
  assert.equal(local.cookieName, 'access_token');
  assert.throws(() => loadConfig({ ...base, COOKIE_SAME_SITE: 'none' }), /requires an HTTPS/);
  assert.throws(() => loadConfig({ ...base, NODE_ENV: 'production' }), /APP_ORIGIN is required/);
  assert.throws(() => loadConfig({ ...base, NODE_ENV: 'production', APP_ORIGIN: 'http://api.example.test' }), /HTTPS/);
  assert.throws(() => loadConfig({ ...base, APP_ORIGIN: 'https://api.example.test/path' }), /only an HTTP/);
  assert.throws(() => loadConfig({ ...base, FRONTEND_ORIGINS: '*' }), /absolute/);
  assert.throws(() => loadConfig({ ...base, JWT_SECRET: 'short' }), /32 bytes/);
  assert.throws(() => loadConfig({ ...base, SWAGGER_PASSWORD: '' }), /8 characters/);
  assert.throws(() => loadConfig({ ...base, TRUST_PROXY: 'true' }), /trusted proxy/);
  const defaults = loadConfig({ ...base, NODE_ENV: 'production', APP_ORIGIN: 'https://api.example.test' });
  assert.equal(defaults.sameSite, 'lax');
  assert.equal(defaults.secure, true);
  const production = loadConfig({ ...base, NODE_ENV: 'production', APP_ORIGIN: 'https://api.example.test', COOKIE_SAME_SITE: 'none', TRUST_PROXY: 'loopback' });
  assert.equal(production.secure, true);
  assert.equal(production.sameSite, 'none');
  assert.equal(production.cookieName, '__Host-access_token');
});
