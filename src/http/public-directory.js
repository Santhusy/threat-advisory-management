'use strict';

const path = require('node:path');

function resolvePublicDirectory(rootDirectory) {
  return path.join(rootDirectory, 'public');
}

module.exports = { resolvePublicDirectory };
