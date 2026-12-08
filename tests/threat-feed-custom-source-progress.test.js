'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const source = fs.readFileSync(
  path.join(process.cwd(), 'src/services/feed-ingestion.js'),
  'utf8'
);

test('website monitoring listing requests run with bounded concurrency and visible progress', () => {
  assert.match(source, /let nextEndpoint=0,completedEndpoints=0/);
  assert.match(source, /const endpointWorker=async\(\)=>/);
  assert.match(source, /Math\.min\(4,endpoints\.length\)/);
  assert.match(source, /Fetching \$\{source\.name\} listing \$\{index\+1\}\/\$\{endpoints\.length\}/);
  assert.match(source, /Fetched \$\{source\.name\} listings: \$\{completedEndpoints\}\/\$\{endpoints\.length\}/);
});

test('each custom source exposes its name and type as the active refresh phase', () => {
  assert.match(source, /Fetching custom source: \$\{source\.name\|\|source\.url\} \(\$\{source\.type\|\|'unknown type'\}\)/);
});
