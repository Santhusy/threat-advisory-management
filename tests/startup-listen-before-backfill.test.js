'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

test('HTTP server binds before legacy inventory analysis backfill runs', () => {
  const source = fs.readFileSync(path.join(__dirname, '../src/server.js'), 'utf8');
  const listen = source.indexOf("server.listen(PORT,'0.0.0.0'");
  const backfill = source.indexOf("persistInventoryAndQueueImpact(unanalysedInventory,'startup-inventory-backfill')");
  assert.notEqual(listen, -1, 'server listen call must exist');
  assert.notEqual(backfill, -1, 'legacy inventory backfill must remain enabled');
  assert.ok(listen < backfill, 'server must bind before the potentially large inventory backfill');
  const afterListen = source.slice(listen, backfill);
  assert.match(afterListen, /setImmediate\(async\(\)=>/);
});
