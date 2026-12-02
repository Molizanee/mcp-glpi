import { strict as assert } from 'node:assert';
import { afterAll, beforeAll, test } from 'bun:test';
import { fileURLToPath } from 'node:url';
import type { Server, Subprocess } from 'bun';
import { z } from 'zod';

const REPO_ROOT = fileURLToPath(new URL('..', import.meta.url));
const SECRETS = ['tok-alice', 'tok-bob', 'tok-revoked', 'tok-midrevoke', 'srv-secret'];
const REFUSED_META = {
  'arara/outcome': 'refused',
  'arara/cause_service': 'glpi',
  'arara/cause_class': 'identity',
  'arara/cause_detail': 'glpi_user_unauthorized',
};

interface GlpiCall { path: string; auth: string | null; entity: string | null }

const glpiCalls: GlpiCall[] = [];
let glpi: Server<undefined>;
let fakeUrl: string;
let mcpUrl: string;
let proc: Subprocess<'ignore', 'pipe', 'pipe'>;
let stdoutText: Promise<string>;
let stderrText: Promise<string>;

function fakeGlpi(req: Request): Response {
  const path = new URL(req.url).pathname;
  const auth = req.headers.get('authorization');
  glpiCalls.push({ path, auth, entity: req.headers.get('glpi-entity') });
  const isSession = path.endsWith('/session');
  const user = auth === 'Bearer tok-alice' ? 'alice' : auth === 'Bearer tok-bob' ? 'bob' : null;
  if (user) {
    if (isSession) return Response.json({});
    if (path.endsWith('/Administration/User/7')) return Response.json({ id: 7, name: user });
    return new Response('not found', { status: 404 });
  }
  if (auth === 'Bearer tok-midrevoke' && isSession) return Response.json({});
  const token = auth?.slice('Bearer '.length) ?? '';
  return Response.json(['ERROR_UNAUTHORIZED', `bad token ${token}`], { status: 401 });
}

function freePort(): number {
  const probe = Bun.serve({ port: 0, fetch: () => new Response() });
  const port = probe.port as number;
  probe.stop(true);
  return port;
}

function serverEnv(port: number, extra: Record<string, string> = {}): Record<string, string> {
  return {
    PATH: process.env.PATH ?? '',
    MCP_TRANSPORT: 'http',
    HOST: '127.0.0.1',
    PORT: String(port),
    MCP_PATH: '/mcp',
    MCP_AUTH_TOKEN: 'srv-secret',
    GLPI_URL: fakeUrl,
    GLPI_USER_TOKEN_HEADER: 'x-glpi-authorization',
    GLPI_ENTITY_ID: '3',
    GLPI_DEBUG: '1',
    ...extra,
  };
}

function spawnServer(env: Record<string, string>) {
  return Bun.spawn([process.execPath, 'src/index.ts'], {
    cwd: REPO_ROOT,
    env,
    stdin: 'ignore',
    stdout: 'pipe',
    stderr: 'pipe',
  });
}

async function waitHealthy(base: string, child: Subprocess): Promise<boolean> {
  const deadline = Date.now() + 10_000;
  while (Date.now() < deadline) {
    if (child.exitCode !== null) return false;
    try {
      if ((await fetch(`${base}/health`)).status === 200) return true;
    } catch {
      // Not listening yet.
    }
    // Polls a real subprocess for readiness; there is no event to await.
    await Bun.sleep(50);
  }
  return false;
}

beforeAll(async () => {
  glpi = Bun.serve({ port: 0, fetch: fakeGlpi });
  fakeUrl = `http://127.0.0.1:${glpi.port}`;
  // A port picked by the probe can be taken before the child binds it: retry.
  for (let attempt = 1; ; attempt++) {
    const port = freePort();
    const child = spawnServer(serverEnv(port));
    const out = new Response(child.stdout).text();
    const err = new Response(child.stderr).text();
    if (await waitHealthy(`http://127.0.0.1:${port}`, child)) {
      proc = child;
      stdoutText = out;
      stderrText = err;
      mcpUrl = `http://127.0.0.1:${port}/mcp`;
      return;
    }
    child.kill();
    await child.exited;
    if (attempt === 3) throw new Error(`MCP server did not start: ${await err}`);
  }
}, 40_000);

afterAll(async () => {
  proc.kill();
  await proc.exited;
  const output = (await stdoutText) + (await stderrText);
  glpi.stop(true);
  for (const secret of SECRETS) {
    assert.ok(!output.includes(secret), `server output leaked ${secret}`);
  }
});

interface RpcOptions { userHeader?: string; sessionId?: string; mcpToken?: string }

async function post(body: unknown, opts: RpcOptions = {}): Promise<Response> {
  const headers: Record<string, string> = {
    'content-type': 'application/json',
    accept: 'application/json, text/event-stream',
    authorization: `Bearer ${opts.mcpToken ?? 'srv-secret'}`,
  };
  if (opts.sessionId) {
    headers['mcp-session-id'] = opts.sessionId;
    headers['mcp-protocol-version'] = '2025-06-18';
  }
  if (opts.userHeader !== undefined) headers['x-glpi-authorization'] = opts.userHeader;
  return fetch(mcpUrl, { method: 'POST', headers, body: JSON.stringify(body) });
}

const rpcMessageSchema = z.object({
  result: z.object({
    content: z.array(z.object({ type: z.string(), text: z.string() })).default([]),
    isError: z.boolean().optional(),
    _meta: z.record(z.string(), z.unknown()).optional(),
    tools: z.array(z.object({ name: z.string() })).default([]),
  }),
});

async function rpcResult(res: Response) {
  assert.equal(res.status, 200);
  const raw = await res.text();
  const dataLines = raw.split('\n').filter((line) => line.startsWith('data: '));
  const json = dataLines.length > 0 ? dataLines[dataLines.length - 1].slice('data: '.length) : raw;
  return { raw, message: rpcMessageSchema.parse(JSON.parse(json)) };
}

const INITIALIZE = {
  jsonrpc: '2.0',
  id: 1,
  method: 'initialize',
  params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'e2e', version: '0' } },
};

async function openSession(userHeader?: string): Promise<string> {
  const res = await post(INITIALIZE, { userHeader });
  await rpcResult(res);
  const sessionId = res.headers.get('mcp-session-id');
  assert.ok(sessionId);
  const ack = await post({ jsonrpc: '2.0', method: 'notifications/initialized' }, { userHeader, sessionId });
  assert.equal(ack.status, 202);
  return sessionId;
}

let nextId = 10;
async function callTool(sessionId: string, userHeader: string, name: string, args: Record<string, unknown>) {
  return rpcResult(
    await post(
      { jsonrpc: '2.0', id: nextId++, method: 'tools/call', params: { name, arguments: args } },
      { userHeader, sessionId }
    )
  );
}

async function assertUserUnauthorized(res: Response): Promise<void> {
  assert.equal(res.status, 401);
  assert.equal(res.headers.get('www-authenticate'), 'Bearer realm="glpi"');
  assert.deepEqual(await res.json(), { error: 'user_unauthorized' });
}

test('discovery without the user header lists the tools without reaching GLPI', async () => {
  const before = glpiCalls.length;
  const sessionId = await openSession();
  const { message } = await rpcResult(
    await post({ jsonrpc: '2.0', id: nextId++, method: 'tools/list' }, { sessionId })
  );
  const names = message.result.tools.map((t) => t.name);
  assert.ok(names.includes('glpi_get_user'));
  assert.ok(!names.includes('glpi_configure_connection'));
  assert.equal(glpiCalls.length, before);
});

test('anything but discovery without the user header is refused before reaching GLPI', async () => {
  const before = glpiCalls.length;
  const sessionId = await openSession();
  const call = { jsonrpc: '2.0', id: nextId++, method: 'tools/call', params: { name: 'glpi_get_user', arguments: { id: 7 } } };
  const list = { jsonrpc: '2.0', id: nextId++, method: 'tools/list' };
  await assertUserUnauthorized(await post(call, { sessionId }));
  await assertUserUnauthorized(await post([list, call], { sessionId }));
  await assertUserUnauthorized(await post([], { sessionId }));
  const notJson = await fetch(mcpUrl, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      accept: 'application/json, text/event-stream',
      authorization: 'Bearer srv-secret',
    },
    body: '{"method":"tools/list"',
  });
  await assertUserUnauthorized(notJson);
  assert.equal(glpiCalls.length, before);
});

test('malformed user headers are refused before reaching GLPI', async () => {
  const before = glpiCalls.length;
  for (const value of ['Bearer a b', '', 'Bearer']) {
    await assertUserUnauthorized(await post(INITIALIZE, { userHeader: value }));
  }
  assert.equal(glpiCalls.length, before);
});

test('a wrong MCP_AUTH_TOKEN keeps the mcp-glpi realm', async () => {
  const res = await post(INITIALIZE, { userHeader: 'Bearer tok-alice', mcpToken: 'wrong' });
  assert.equal(res.status, 401);
  assert.equal(res.headers.get('www-authenticate'), 'Bearer realm="mcp-glpi"');
});

test('each request uses the GLPI token it carries, even within one session', async () => {
  const sessionId = await openSession('Bearer tok-alice');
  const alice = await callTool(sessionId, 'Bearer tok-alice', 'glpi_get_user', { id: 7 });
  const bob = await callTool(sessionId, 'Bearer tok-bob', 'glpi_get_user', { id: 7 });
  assert.match(alice.message.result.content[0].text, /"alice"/);
  assert.match(bob.message.result.content[0].text, /"bob"/);
  const userCalls = glpiCalls.filter((c) => c.path.endsWith('/Administration/User/7'));
  assert.deepEqual(userCalls.map((c) => c.auth), ['Bearer tok-alice', 'Bearer tok-bob']);
  assert.ok(userCalls.every((c) => c.entity === '3'));
});

test('a token GLPI rejects at validation gets 401 realm="glpi"', async () => {
  await assertUserUnauthorized(await post(INITIALIZE, { userHeader: 'Bearer tok-revoked' }));
});

test('a token GLPI rejects mid-tool yields an isError result with arara metadata', async () => {
  const sessionId = await openSession('Bearer tok-midrevoke');
  const { raw, message } = await callTool(sessionId, 'Bearer tok-midrevoke', 'glpi_get_user', { id: 7 });
  assert.equal(message.result.isError, true);
  assert.equal(message.result.content[0].text, 'GLPI refused the user credentials. Sign in to GLPI again.');
  assert.deepEqual(message.result._meta, REFUSED_META);
  assert.ok(!raw.includes('tok-midrevoke'));
});

test('connection tools reflect per-user mode', async () => {
  const sessionId = await openSession('Bearer tok-alice');
  const { message: list } = await rpcResult(
    await post({ jsonrpc: '2.0', id: nextId++, method: 'tools/list' }, { userHeader: 'Bearer tok-alice', sessionId })
  );
  const names = list.result.tools.map((t) => t.name);
  assert.ok(!names.includes('glpi_configure_connection'));
  assert.ok(names.includes('glpi_connection_status'));

  const configure = await callTool(sessionId, 'Bearer tok-alice', 'glpi_configure_connection', { url: fakeUrl });
  assert.equal(configure.message.result.isError, true);

  const status = await callTool(sessionId, 'Bearer tok-alice', 'glpi_connection_status', {});
  const statusText = status.message.result.content[0].text;
  assert.match(statusText, /"authMethod": "bearer"/);
  assert.ok(!statusText.includes('tok-alice'));
});

test('startup is refused when a global GLPI credential is set', async () => {
  for (const name of ['GLPI_PASSWORD', 'GLPI_ACCESS_TOKEN']) {
    const child = spawnServer(serverEnv(freePort(), { [name]: 'x' }));
    const [code, stderr] = await Promise.all([child.exited, new Response(child.stderr).text()]);
    assert.equal(code, 1);
    assert.ok(stderr.includes(name), stderr);
  }
}, 20_000);
