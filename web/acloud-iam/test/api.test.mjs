import assert from 'node:assert/strict';
import { test } from 'node:test';
import { api } from '../src/api.mjs';

test('only scoped write treats an unreadable result as uncertain', async (t) => {
  t.mock.method(globalThis, 'fetch', async url => new Response('not JSON', {status:502}));
  await assert.rejects(api('/scoped/changes', {method:'POST', body:'{}'}),
    err => err.status === 502 && err.uncertain && /确认是否已保存/.test(err.message));
  await assert.rejects(api('/scoped/check', {method:'POST', body:'{}'}),
    err => err.status === 502 && !err.uncertain);
});

test('scoped policy JSON is transmitted without rounding', async (t) => {
  const policy='{"Condition":{"NumericEquals":{"x":90071992547409931231025,"y":0.123456789012345678901}}}';
  const body=JSON.stringify({change:{kind:'policy', document_json:policy},expected_revision:42});
  t.mock.method(globalThis, 'fetch', async (url, opts) => {
    assert.equal(url, '/api/scoped/changes');
    assert.equal(JSON.parse(opts.body).change.document_json, policy);
    return Response.json({revision:43}, {status:201});
  });
  assert.equal((await api('/scoped/changes', {method:'POST',body})).revision,43);
});
