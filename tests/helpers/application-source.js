'use strict';

const fs = require('node:fs');
const path = require('node:path');

const repositoryRoot = path.resolve(__dirname, '../..');
const sourceRoot = path.join(repositoryRoot, 'src');
const frontendRoot = path.join(repositoryRoot, 'frontend');
const reactFiles = ['main.jsx', 'api.js', 'App.jsx', 'ModulePages.jsx'];

function readMarkup() {
  return fs.readFileSync(path.join(frontendRoot, 'index.html'), 'utf8');
}

function readStyles() {
  return fs.readFileSync(path.join(frontendRoot, 'src/styles.css'), 'utf8');
}

function readScripts() {
  return reactFiles.map(name => fs.readFileSync(path.join(frontendRoot, 'src', name), 'utf8'));
}

function readFrontendSource(filename) {
  if (filename) {
    if (!/^[a-z0-9-]+\.(?:jsx|js|css)$/i.test(filename)) {
      throw new TypeError('Frontend filename must be a simple React source filename.');
    }
    return fs.readFileSync(path.join(frontendRoot, 'src', filename), 'utf8');
  }
  return [readMarkup(), readStyles(), ...readScripts()].join('\n');
}

function readModuleSource(folder, filename) {
  if (typeof filename !== 'string' || !/^[a-z0-9-]+\.js$/i.test(filename)) {
    throw new TypeError('Module filename must be a simple JavaScript filename.');
  }
  return fs.readFileSync(path.join(sourceRoot, folder, filename), 'utf8');
}

function readRouteSource(filename) {
  return readModuleSource('routes', filename);
}

function readServiceSource(filename) {
  return readModuleSource('services', filename);
}

function readServerSource() {
  const server = fs.readFileSync(path.join(sourceRoot, 'server.js'), 'utf8');
  const routesDirectory = path.join(sourceRoot, 'routes');
  const routes = fs.readdirSync(routesDirectory)
    .filter(name => name.endsWith('.js'))
    .sort()
    .map(name => readRouteSource(name));
  const servicesDirectory = path.join(sourceRoot, 'services');
  const services = fs.readdirSync(servicesDirectory)
    .filter(name => name.endsWith('.js'))
    .sort()
    .map(name => readServiceSource(name));
  return [server, ...routes, ...services].join('\n');
}

module.exports = {
  readMarkup,
  readStyles,
  readScripts,
  readFrontendSource,
  readModuleSource,
  readRouteSource,
  readServiceSource,
  readServerSource
};
