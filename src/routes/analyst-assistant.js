'use strict';

async function handleAnalystAssistantRoutes({ req, res, u, a, body, send, assistant }) {
  if (!u?.pathname?.startsWith('/api/analyst-assistant')) return false;
  if (!a?.user) { send(res, 401, { error: 'Authentication is required.' }); return true; }
  if (req.method === 'GET' && u.pathname === '/api/analyst-assistant/status') {
    send(res, 200, assistant.status());
    return true;
  }
  if (req.method === 'POST' && u.pathname === '/api/analyst-assistant/query') {
    const values = await body(req);
    try {
      const result = await assistant.query(values.question, a.user);
      send(res, 200, result);
    } catch (error) {
      send(res, 400, { error: error.message || 'Assistant request could not be processed.' });
    }
    return true;
  }
  send(res, 404, { error: 'Analyst assistant endpoint not found.' });
  return true;
}

module.exports = { handleAnalystAssistantRoutes };
