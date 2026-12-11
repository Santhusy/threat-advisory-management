'use strict';

function discoveryReviewMetadata(oldFinding, batchId, now = new Date().toISOString()) {
  if (oldFinding) {
    return {
      discoveryBatchId: oldFinding.discoveryBatchId || '',
      discoveryBatchAt: oldFinding.discoveryBatchAt || '',
      discoveryReviewStatus: oldFinding.discoveryReviewStatus || 'Reviewed',
      discoveryReviewedAt: oldFinding.discoveryReviewedAt || ''
    };
  }
  return {
    discoveryBatchId: String(batchId || ''),
    discoveryBatchAt: now,
    discoveryReviewStatus: 'New',
    discoveryReviewedAt: ''
  };
}

module.exports = { discoveryReviewMetadata };
