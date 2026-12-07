'use strict';

const fs = require('node:fs');
const path = require('node:path');

function resolvePublicDirectory(rootDirectory, sourceDirectory) {
  const generatedDirectory = path.join(rootDirectory, 'public');
  if (fs.existsSync(path.join(generatedDirectory, 'index.html'))) return generatedDirectory;

  const trackedDirectory = path.join(sourceDirectory, 'public');
  if (fs.existsSync(path.join(trackedDirectory, 'index.html'))) return trackedDirectory;

  return generatedDirectory;
}

module.exports = { resolvePublicDirectory };
