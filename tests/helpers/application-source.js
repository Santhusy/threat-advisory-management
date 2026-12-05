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

function readRouteSource(filename) {
  if (typeof filename !== 'string' || !/^[a-z0-9-]+\.js$/i.test(filename)) {
    throw new TypeError('Route filename must be a simple JavaScript filename.');
  }
  return fs.readFileSync(path.join(sourceRoot, 'routes', filename), 'utf8');
}

function readServerSource() {
  const server = fs.readFileSync(path.join(sourceRoot, 'server.js'), 'utf8');
  const routesDirectory = path.join(sourceRoot, 'routes');
  const routes = fs.readdirSync(routesDirectory)
    .filter(name => name.endsWith('.js'))
    .sort()
    .map(name => readRouteSource(name));
  return [server, ...routes].join('\n');
}

module.exports = {
  readMarkup,
  readStyles,
  readScripts,
  readFrontendSource,
  readRouteSource,
  readServerSource
};
