'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const source = fs.readFileSync(
  path.join(process.cwd(), 'src/services/feed-ingestion.js'),
  'utf8'
);

test('custom RSS sources have a bounded network timeout', () => {
  assert.match(
    source,
    /source\.type===['"]RSS \/ Atom['"][\s\S]{0,250}AbortSignal\.timeout\(30000\)/
  );
});

test('website monitoring detail pages use bounded parallel workers and report progress', () => {
  assert.match(source, /const detailRows=\[\.\.\.dedup\.values\(\)\]/);
  assert.match(source, /const detailWorker=async\(\)=>/);
  assert.match(source, /Math\.min\(8,detailRows\.length\)/);
  assert.match(source, /AbortSignal\.timeout\(30000\)/);
  assert.match(source, /Fetching \$\{source\.name\} details: \$\{completedDetails\}\/\$\{detailRows\.length\}/);
});
