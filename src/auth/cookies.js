'use strict';

function readCookie(req, name) {
  const header = String(req && req.headers && req.headers.cookie || '');
  const target = String(name || '').trim();
  if (!target) return '';

  for (const entry of header.split(';')) {
    const separator = entry.indexOf('=');
    if (separator < 0 || entry.slice(0, separator).trim() !== target) continue;
    const value = entry.slice(separator + 1).trim();
    try {
      return decodeURIComponent(value);
    } catch {
      return value;
    }
  }
  return '';
}

module.exports = { readCookie };
