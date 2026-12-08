'use strict';

function archiveInventoryFindings(db, inventoryItem, appendRemediationAudit) {
  const inventoryId = String(inventoryItem?.id || '');
  if (!inventoryId) return 0;
  const results = Array.isArray(db?.results) ? db.results : [];
  const removedAt = new Date().toISOString();
  let archived = 0;

  for (const result of results) {
    if (String(result?.inventoryItemId || '') !== inventoryId) continue;
    if (String(result.verdict || '').toUpperCase() === 'INVENTORY REMOVED') continue;

    const previousStatus = String(result.status || 'Open');
    result.verdict = 'INVENTORY REMOVED';
    result.status = 'N/A';
    result.inventoryRemovedAt = removedAt;
    result.notes = [String(result.notes || '').trim(), 'Inventory component removed on ' + removedAt + '. Finding retained for audit history.']
      .filter(Boolean).join('\n');
    result.updatedAt = removedAt;

    if (typeof appendRemediationAudit === 'function') {
      appendRemediationAudit(result, 'Inventory component removed', {
        previousStatus,
        status: 'N/A',
        changedBy: 'System - inventory removal',
        changedById: '',
        changedAt: removedAt,
        reason: 'The linked inventory component was removed. The finding is archived and retained for audit history.',
        source: 'Inventory management'
      });
    }
    archived += 1;
  }

  return archived;
}

module.exports = { archiveInventoryFindings };
