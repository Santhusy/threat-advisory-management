'use strict';

function groupImpactEmailOutboxItems(items = []) {
  const groups = new Map();
  for (const item of Array.isArray(items) ? items : []) {
    const isAffected = item?.type === 'affected';
    const key = isAffected ? 'affected:' + String(item.userId || '') : 'single:' + String(item.id || '');
    if (!groups.has(key)) groups.set(key, { type: isAffected ? 'affected' : 'single', userId: item.userId, items: [] });
    groups.get(key).items.push(item);
  }
  return [...groups.values()];
}

function summarizeAffectedEmailBatch(items = []) {
  const findings = Array.isArray(items) ? items : [];
  if (!findings.length) return { subject: '', text: '' };
  if (findings.length === 1) return { subject: findings[0].subject, text: findings[0].text };

  const componentKeys = new Set(findings.map(item => {
    const body = String(item.text || '');
    const product = body.match(/^Product:\s*(.+)$/mi)?.[1] || '—';
    const component = body.match(/^Component:\s*(.+)$/mi)?.[1] || '—';
    const version = body.match(/^Inventory version:\s*(.+)$/mi)?.[1] || '—';
    const environment = body.match(/^Environment:\s*(.+)$/mi)?.[1] || '—';
    return [product, component, version, environment].join('|');
  }));
  const subject = 'Threavise vulnerability summary: ' + findings.length +
    ' findings across ' + componentKeys.size + ' component track(s)';
  const sections = findings.map((item, index) =>
    'Finding ' + (index + 1) + ': ' + String(item.subject || 'Vulnerability finding') + '\n' +
    String(item.text || '')
  );
  const text = 'The following ' + findings.length +
    ' new or changed vulnerability findings are assigned to you. They are consolidated into one owner summary.\n\n' +
    sections.join('\n\n----------------------------------------\n\n');
  return { subject, text };
}

module.exports = { groupImpactEmailOutboxItems, summarizeAffectedEmailBatch };
