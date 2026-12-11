'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');

const modulePages = fs.readFileSync('frontend/src/ModulePages.jsx', 'utf8');
const app = fs.readFileSync('frontend/src/App.jsx', 'utf8');
const entry = fs.readFileSync('frontend/src/main.jsx', 'utf8');
const boundary = fs.readFileSync('frontend/src/AppErrorBoundary.jsx', 'utf8');

test('component CVE expander evaluates its mapped list as a JSX expression', () => {
  assert.match(modulePages, /<ul>\s*\{\[\.\.\.\(componentGroups\.find/);
  assert.match(modulePages, /\.map\(item => <li key=\{item\.id\}>/);
});

test('component grouping safely ignores invalid API rows', () => {
  for (const source of [modulePages, app]) {
    assert.match(source, /Array\.isArray\(rows\) \? rows\.filter\(row => row && typeof row === "object" && !Array\.isArray\(row\)\) : \[\]/);
  }
});

test('React root has an error boundary with a recovery action', () => {
  assert.match(entry, /<AppErrorBoundary><App \/><\/AppErrorBoundary>/);
  assert.match(boundary, /getDerivedStateFromError/);
  assert.match(boundary, /Try again/);
});
