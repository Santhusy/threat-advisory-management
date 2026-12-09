'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { gunzipSync } = require('node:zlib');
const { send } = require('../src/http/http-utils');

function mockResponse(acceptEncoding = '') {
  return {
    req: { headers: { 'accept-encoding': acceptEncoding } },
    status: null,
    headers: null,
    body: null,
    writeHead(status, headers) {
      this.status = status;
      this.headers = headers;
    },
    end(body) {
      this.body = Buffer.from(body);
    }
  };
}

test('large JSON responses are gzip-compressed when the client accepts gzip', () => {
  const payload = { data: 'Threavise workspace '.repeat(12000) };
  const response = mockResponse('br, gzip');
  send(response, 200, payload);

  assert.equal(response.status, 200);
  assert.equal(response.headers['content-encoding'], 'gzip');
  assert.match(response.headers.vary, /Accept-Encoding/i);
  assert.equal(Number(response.headers['content-length']), response.body.length);
  assert.deepEqual(JSON.parse(gunzipSync(response.body).toString('utf8')), payload);
  assert.ok(response.body.length < Buffer.byteLength(JSON.stringify(payload)));
});

test('small JSON responses remain uncompressed', () => {
  const response = mockResponse('gzip');
  send(response, 200, { ok: true });

  assert.equal(response.headers['content-encoding'], undefined);
  assert.deepEqual(JSON.parse(response.body.toString('utf8')), { ok: true });
});

test('large JSON responses remain readable for clients that do not accept gzip', () => {
  const payload = { data: 'x'.repeat(140 * 1024) };
  const response = mockResponse('br, deflate');
  send(response, 200, payload);

  assert.equal(response.headers['content-encoding'], undefined);
  assert.deepEqual(JSON.parse(response.body.toString('utf8')), payload);
});

test('gzip quality zero is respected and caller response headers are retained', () => {
  const payload = { data: 'x'.repeat(140 * 1024) };
  const response = mockResponse('gzip;q=0, br');
  send(response, 429, payload, { 'retry-after': '30' });

  assert.equal(response.status, 429);
  assert.equal(response.headers['content-encoding'], undefined);
  assert.equal(response.headers['retry-after'], '30');
  assert.deepEqual(JSON.parse(response.body.toString('utf8')), payload);
});


test('duplicate JSON responses are ignored after headers have been sent', () => {
  const response = mockResponse();
  send(response, 200, { ok: true });
  const originalBody = response.body;
  response.headersSent = true;

  assert.equal(send(response, 500, { error: 'late failure' }), false);
  assert.equal(response.status, 200);
  assert.deepEqual(response.body, originalBody);
});

test('JSON responses are ignored for destroyed or ended responses', () => {
  const destroyed = mockResponse();
  destroyed.destroyed = true;
  assert.equal(send(destroyed, 500, { error: 'closed' }), false);
  assert.equal(destroyed.status, null);

  const ended = mockResponse();
  ended.writableEnded = true;
  assert.equal(send(ended, 500, { error: 'ended' }), false);
  assert.equal(ended.status, null);
});
