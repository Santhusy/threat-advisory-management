'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { readFrontendSource } = require('./helpers/application-source');

const frontend = readFrontendSource();

test('Threat Intelligence News ignores stale filter and refresh responses', () => {
  const start = frontend.indexOf('function ThreatIntelligenceNewsPage()');
  const end = frontend.indexOf('\nfunction ', start + 10);
  const page = frontend.slice(start, end);
  assert.match(page, /const loadRequestSequence = useRef\(0\)/);
  assert.match(page, /const requestId = \+\+loadRequestSequence\.current/);
  assert.match(page, /if \(requestId !== loadRequestSequence\.current\) return/);
  assert.match(page, /if \(requestId === loadRequestSequence\.current\) setError/);
  assert.match(page, /if \(requestId === loadRequestSequence\.current\) setLoading\(false\)/);
  assert.match(page, /loadRequestSequence\.current \+= 1/);
});
