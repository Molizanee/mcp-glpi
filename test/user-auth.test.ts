import { strict as assert } from 'node:assert';
import { afterEach, test } from 'bun:test';
import {
  GLOBAL_CREDENTIAL_VARS,
  UserClientRegistry,
  parseUserBearer,
  readUserTokenHeader,
} from '../src/user-auth.js';

type FetchHandler = (url: string, init?: RequestInit) => Promise<Response>;

const originalFetch = global.fetch;

function installFetch(handler: FetchHandler) {
  global.fetch = handler as unknown as typeof fetch;
}

afterEach(() => {
  global.fetch = originalFetch;
});

/** Fake GLPI: 200 for `Bearer good-*`, 401 otherwise. Records every call. */
function installGlpi(): { url: string; auth?: string; entity?: string }[] {
  const calls: { url: string; auth?: string; entity?: string }[] = [];
  installFetch(async (url, init) => {
    const headers = init?.headers as Record<string, string> | undefined;
    calls.push({ url, auth: headers?.Authorization, entity: headers?.['GLPI-Entity'] });
    if (headers?.Authorization?.startsWith('Bearer good-')) return new Response('{}', { status: 200 });
    return new Response('["ERROR_UNAUTHORIZED","no"]', { status: 401 });
  });
  return calls;
}

const BASE = { url: 'https://glpi.test', maxRetries: 0, retryBaseDelayMs: 1 };

const ENV = {
  GLPI_USER_TOKEN_HEADER: 'X-GLPI-Authorization',
  MCP_TRANSPORT: 'http',
  GLPI_URL: 'https://glpi.test',
  MCP_AUTH_TOKEN: 's',
};

test('parseUserBearer accepts only an exact Bearer b64token', () => {
  assert.equal(parseUserBearer('Bearer abc.DEF-_~+/=='), 'abc.DEF-_~+/==');
  for (const bad of [null, '', 'Bearer', 'Bearer ', 'Bearer a b', 'Bearer a\nb', 'Basic abc', 'Bearer abc=x']) {
    assert.equal(parseUserBearer(bad), null, JSON.stringify(bad));
  }
});

test('readUserTokenHeader returns the lowercased header name', () => {
  assert.equal(readUserTokenHeader(ENV), 'x-glpi-authorization');
});

test('readUserTokenHeader is off without the variable', () => {
  assert.equal(readUserTokenHeader({ ...ENV, GLPI_USER_TOKEN_HEADER: undefined }), undefined);
  assert.equal(readUserTokenHeader({ ...ENV, GLPI_USER_TOKEN_HEADER: '  ' }), undefined);
});

test('readUserTokenHeader requires GLPI_URL, MCP_AUTH_TOKEN and MCP_TRANSPORT=http', () => {
  assert.throws(() => readUserTokenHeader({ ...ENV, GLPI_URL: undefined }), /GLPI_URL/);
  assert.throws(() => readUserTokenHeader({ ...ENV, MCP_AUTH_TOKEN: undefined }), /MCP_AUTH_TOKEN/);
  assert.throws(() => readUserTokenHeader({ ...ENV, MCP_TRANSPORT: undefined }), /MCP_TRANSPORT/);
});

test('readUserTokenHeader refuses any global GLPI credential', () => {
  for (const v of GLOBAL_CREDENTIAL_VARS) {
    assert.throws(() => readUserTokenHeader({ ...ENV, [v]: 'x' }), new RegExp(v));
    assert.equal(readUserTokenHeader({ ...ENV, [v]: '' }), 'x-glpi-authorization');
  }
});

test('readUserTokenHeader refuses the authorization header and invalid names', () => {
  assert.throws(() => readUserTokenHeader({ ...ENV, GLPI_USER_TOKEN_HEADER: 'Authorization' }), /authorization/);
  assert.throws(() => readUserTokenHeader({ ...ENV, GLPI_USER_TOKEN_HEADER: 'bad header' }), /header name/);
});

test('clientFor reuses one client per token', () => {
  const reg = new UserClientRegistry({ baseConfig: BASE });
  const a = reg.clientFor('good-a');
  assert.equal(reg.clientFor('good-a'), a);
  assert.notEqual(reg.clientFor('good-b'), a);
});

test('check caches a successful validation until it expires', async () => {
  const calls = installGlpi();
  let now = 1_000_000;
  const reg = new UserClientRegistry({ baseConfig: BASE, now: () => now });
  assert.equal(await reg.check('good-a'), 'valid');
  assert.equal(await reg.check('good-a'), 'valid');
  assert.equal(calls.length, 1);
  assert.match(calls[0].url, /\/api\.php\/v3\.0\/session$/);
  now += 5 * 60_000 + 1;
  assert.equal(await reg.check('good-a'), 'valid');
  assert.equal(calls.length, 2);
});

test('check refuses a token GLPI rejects and forgets it', async () => {
  installGlpi();
  const reg = new UserClientRegistry({ baseConfig: BASE });
  reg.clientFor('good-a');
  const before = reg.size;
  assert.equal(await reg.check('bad'), 'refused');
  assert.equal(reg.size, before);
});

test('check propagates GLPI failures other than 401/403', async () => {
  installFetch(async () => new Response('down', { status: 503 }));
  const reg = new UserClientRegistry({ baseConfig: BASE });
  await assert.rejects(reg.check('good-a'));
});

test('an idle entry is replaced after the idle TTL', () => {
  let now = 1_000_000;
  const reg = new UserClientRegistry({ baseConfig: BASE, now: () => now });
  const a = reg.clientFor('good-a');
  now += 10 * 60_000 + 1;
  assert.notEqual(reg.clientFor('good-a'), a);
});

test('maxEntries evicts the least recently used token', () => {
  const reg = new UserClientRegistry({ baseConfig: BASE, maxEntries: 2 });
  const a = reg.clientFor('a');
  reg.clientFor('b');
  reg.clientFor('c');
  assert.equal(reg.size, 2);
  assert.notEqual(reg.clientFor('a'), a);
});

test('requests carry the user token and the configured entity', async () => {
  const calls = installGlpi();
  const reg = new UserClientRegistry({ baseConfig: { ...BASE, entityId: 3 } });
  await reg.clientFor('good-a').http.request('Administration/User/7');
  assert.equal(calls.length, 1);
  assert.equal(calls[0].auth, 'Bearer good-a');
  assert.equal(calls[0].entity, '3');
});
