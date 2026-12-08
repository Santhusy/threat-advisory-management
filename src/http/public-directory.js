'use strict';

const path = require('node:path');

// Only the compiled React application is served. Tracked source files are
// never used as a production fallback when a build has been skipped.
function resolvePublicDirectory(rootDirectory) {
  return path.join(rootDirectory, 'public');
}

module.exports = { resolvePublicDirectory };
