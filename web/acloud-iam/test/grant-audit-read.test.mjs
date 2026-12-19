import assert from 'node:assert/strict';
import {once} from 'node:events';
import {createServer} from 'node:http';
import test from 'node:test';
import {readGrantAuditPage,readRestrictedGrantAuditPage} from '../src/grant-audit-read.mjs';

const body = JSON.stringify({
  scope: 'a/example/project', active_role: {account: 'a/example', role: 'a/example/auditor'},
  cursor: 'opaque-cursor', operation: 'revoke', filter: {field: 'role', value: 'reader'}, limit: 30,
});

async function withResponses(t, statuses, run, onResponse) {
  const requests = [];
  const server = createServer(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    requests.push([req.method, req.url, Buffer.concat(chunks).toString()]);
    const status = statuses[requests.length - 1] ?? 500;
    res.writeHead(status, {'Content-Type': 'application/json'});
    res.end(JSON.stringify(status === 200 ? {items: [], next_cursor: null} : {error: 'test response'}));
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => new Promise(resolve => server.close(resolve)));
  const base = 'http://127.0.0.1:' + server.address().port;
  const original = globalThis.fetch;
  t.mock.method(globalThis, 'fetch', async (route, options) => {
    const response = await original(base + route, options);
    onResponse?.(response);
    return response;
  });
  await run(requests);
}

test('a revision conflict retries the exact scope, role, filter and cursor', async t => {
  await withResponses(t, [409, 200], async requests => {
    assert.deepEqual(await readGrantAuditPage(body), {items: [], next_cursor: null});
    assert.deepEqual(requests, Array.from({length: 2}, () => ['POST', '/api/scoped/grant-audit-page', body]));
  });
});

test('retries at most once, and surfaces a second conflict', async t => {
  await withResponses(t, [409, 409, 200], async requests => {
    await assert.rejects(readGrantAuditPage(body), {status: 409});
    assert.equal(requests.length, 2);
  });
});

test('does not retry access denials, an invalid cursor, or Policy unavailability', async t => {
  await withResponses(t, [403, 400, 503], async requests => {
    for (const status of [403, 400, 503]) await assert.rejects(readGrantAuditPage(body), {status});
    assert.equal(requests.length, 3);
  });
});

test('a role or scope change cancels the pending retry', async t => {
  const controller = new AbortController();
  await withResponses(t, [409, 200], async requests => {
    await assert.rejects(readGrantAuditPage(body, controller.signal), {name: 'AbortError'});
    assert.equal(requests.length, 1);
  }, response => {
    if (response.status === 409) setTimeout(() => controller.abort(), 5);
  });
});

test('a permission revocation during a retry surfaces the server denial', async t => {
  await withResponses(t, [409, 403, 200], async requests => {
    await assert.rejects(readGrantAuditPage(body), {status: 403});
    assert.deepEqual(requests, Array.from({length: 2}, () => ['POST', '/api/scoped/grant-audit-page', body]));
  });
});

test('a normal page only sends one request', async t => {
  await withResponses(t, [200], async requests => {
    assert.deepEqual(await readGrantAuditPage(body), {items: [], next_cursor: null});
    assert.equal(requests.length, 1);
  });
});

test('restricted audit retries its own endpoint and never falls back after denial', async t => {
  const request = JSON.stringify({
    scope: 'a/example/project', active_role: {account: 'a/example', role: 'a/example/auditor'},
    cursor: 'opaque-cursor', limit: 30,
  });
  await withResponses(t, [409, 403], async requests => {
    await assert.rejects(readRestrictedGrantAuditPage(request), {status: 403});
    assert.deepEqual(requests, Array.from({length: 2}, () => [
      'POST', '/api/scoped/restricted-grant-audit-page', request,
    ]));
  });
});
