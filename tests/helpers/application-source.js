'use strict';

const fs = require('node:fs');
const path = require('node:path');

const repositoryRoot = path.resolve(__dirname, '../..');
const sourceRoot = path.join(repositoryRoot, 'src');

function readMarkup() {
  return fs.readFileSync(path.join(sourceRoot, 'public/index.html'), 'utf8');
}

function readStyles() {
  return fs.readFileSync(path.join(sourceRoot, 'public/css/app.css'), 'utf8');
}

function readScripts() {
  const directory = path.join(sourceRoot, 'public/js');
  return fs.readdirSync(directory)
    .filter(name => name.endsWith('.js'))
    .sort()
    .map(name => fs.readFileSync(path.join(directory, name), 'utf8'));
}

function readFrontendSource() {
  return [readMarkup(), readStyles(), ...readScripts()].join('\n');
}

function readServerSource() {
  return fs.readFileSync(path.join(sourceRoot, 'server.js'), 'utf8');
}

module.exports = {
  readMarkup,
  readStyles,
  readScripts,
  readFrontendSource,
  readServerSource
};
