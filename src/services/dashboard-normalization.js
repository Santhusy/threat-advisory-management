'use strict';

function normalizeDashboardResults({ results = [], inventory = [], onPremInventory = [], products = [], teams = [] } = {}) {
  const allInventory = [...inventory, ...onPremInventory];
  const inventoryById = new Map(allInventory.map(item => [String(item.id || '').trim(), item]).filter(([id]) => id));
  const productsById = new Map(products.map(product => [String(product.id || '').trim(), product]).filter(([id]) => id));
  const normalize = value => String(value || '').trim().toLowerCase();
  const productsByName = new Map(products.map(product => [normalize(product.name), product]).filter(([name]) => name));
  const teamsById = new Map(teams.map(team => [String(team.id || ''), team]));
  const resolveInventory = row => {
    const id = String(row.inventoryItemId || row.inventoryId || row.inventoryComponentId || '').trim();
    if (id && inventoryById.has(id)) return inventoryById.get(id);
    const component = normalize(row.matched || row.component || row.componentName);
    if (!component) return null;
    const productId = String(row.productId || row.productMasterId || '').trim();
    const product = normalize(row.product);
    const candidates = allInventory.filter(item =>
      normalize(item.component) === component &&
      (!productId || [item.productId, item.productMasterId].some(value => String(value || '') === productId)) &&
      (!product || normalize(item.product) === product)
    );
    return { item: candidates.length === 1 ? candidates[0] : null, ambiguous: candidates.length > 1 };
  };

  return results.map(row => {
    const resolved = resolveInventory(row);
    const inventoryItem = resolved?.item || (resolved && Object.prototype.hasOwnProperty.call(resolved, 'ambiguous') ? null : resolved);
    const ambiguousInventoryMatch = !!resolved?.ambiguous;
    const productId = String(row.productId || row.productMasterId || inventoryItem?.productId || inventoryItem?.productMasterId || '').trim();
    const productRecord = (productId && productsById.get(productId)) ||
      productsByName.get(normalize(row.product || inventoryItem?.product));
    // Ambiguous legacy component matches must remain unassigned; do not infer
    // ownership from product name or a stale result team in this case.
    const teamId = String(inventoryItem?.teamId || (ambiguousInventoryMatch ? '' : (row.teamId || productRecord?.teamId || '')));
    const team = teamsById.get(teamId);
    return {
      ...row,
      inventoryItemId: row.inventoryItemId || row.inventoryId || row.inventoryComponentId || inventoryItem?.id || '',
      productId: productId || productRecord?.id || '',
      product: row.product || inventoryItem?.product || productRecord?.name || '',
      component: inventoryItem?.component || row.matched || row.component || row.componentName || '',
      teamId,
      teamName: team?.name || team?.displayName || team?.teamName || row.teamName || 'Unassigned'
    };
  });
}

module.exports = { normalizeDashboardResults };
