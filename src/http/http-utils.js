'use strict';

const { Buffer } = require('node:buffer');
const { gzipSync } = require('node:zlib');

const JSON_GZIP_THRESHOLD_BYTES = 128 * 1024;

function acceptsGzip(res) {
  const header = String(res && res.req && res.req.headers && res.req.headers['accept-encoding'] || '');
  return header.split(',').some(entry => {
    const [coding, ...parameters] = entry.trim().toLowerCase().split(';');
    if (coding !== 'gzip') return false;
    const quality = parameters.map(value => value.trim()).find(value => value.startsWith('q='));
    return !quality || Number(quality.slice(2)) > 0;
  });
}

function appendVary(existing, value) {
  const values = String(existing || '').split(',').map(item => item.trim()).filter(Boolean);
  if (!values.some(item => item.toLowerCase() === value.toLowerCase())) values.push(value);
  return values.join(', ');
}

function send(res, status, obj, headers = {}) {
  // A request may reach a fallback/error handler after another async path has
  // already committed its response. Never attempt a second writeHead().
  if (!res || res.headersSent || res.destroyed || res.writableEnded) return false;
  const payload = Buffer.from(JSON.stringify(obj));
  const responseHeaders = {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    ...headers
  };

  if (payload.length >= JSON_GZIP_THRESHOLD_BYTES && acceptsGzip(res)) {
    const compressed = gzipSync(payload);
    responseHeaders['content-encoding'] = 'gzip';
    responseHeaders['content-length'] = compressed.length;
    responseHeaders.vary = appendVary(responseHeaders.vary, 'Accept-Encoding');
    res.writeHead(status, responseHeaders);
    res.end(compressed);
    return true;
  }

  res.writeHead(status, responseHeaders);
  res.end(payload);
  return true;
}

function body(req) {
  return new Promise((ok, no) => {
    let s = '';
    req.on('data', c => {
      s += c;
      if (s.length > 1e7) no(Error('Request too large'));
    });
    req.on('end', () => {
      try {
        ok(JSON.parse(s || '{}'));
      } catch (e) {
        no(e);
      }
    });
    req.on('error', no);
  });
}

function download(res, name, buf, type = 'text/csv; charset=utf-8') {
  if (!res || res.headersSent || res.destroyed || res.writableEnded) return false;
  res.writeHead(200, {
    'content-type': type,
    'content-disposition': `attachment; filename="${name}"`,
    'content-length': buf.length,
    'cache-control': 'no-store'
  });
  res.end(buf);
  return true;
}

module.exports = { send, body, download };
