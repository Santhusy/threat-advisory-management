The dashboard High-risk CVE / EPSS watchlist displays totals based on unique CVE/advisory IDs: tracked advisories, high-risk IDs, Critical, High, CISA KEV and records with an EPSS score. The component/product rows remain separate for inventory context, so row counts may be higher than unique-CVE counts. CISA KEV is also included in Critical priority.

The manual Impact Scanner action first calls the integrated feed refresh, which fetches enabled built-in and configured threat sources and attempts the scheduled EPSS synchronization, then runs the impact scan against the refreshed advisory data. The EPSS full dataset retains its existing daily synchronization policy; a manual scan does not force a full EPSS dataset download every time.


## Watchlist filtering and pagination

The High-risk CVE / EPSS watchlist includes only Critical / High CVSS, CISA Known Exploited Vulnerabilities (KEV), or records whose EPSS score meets the configured high-EPSS threshold. Other lower-priority entries are excluded. EPSS is a predicted exploitation-probability score; CISA KEV is the confirmed-known-exploited signal. The list is paginated with Previous / Next controls.

## Latest Impact Findings team filter

A team dropdown filters the Latest Impact Findings table to All teams or one selected team. The table shows how many currently displayed findings match the selection. Changing the filter collapses any expanded row timelines.


## Team-level data visibility

Team users receive dashboard results, Product Inventory, on-premises inventory, products, related advisories and remediation audit events only for the team IDs assigned to their account. Direct access to another team's finding by ID is denied. Admin and Super Admin can view all teams. Team inventory writes are merged without overwriting other teams' records.

## Shared feed-refresh status

Manual feed refresh runs as a background server job and returns immediately. A single server-side feed-refresh status is available to all authenticated users. A refresh already in progress returns an informational response rather than a conflict error. The dashboard displays who started the refresh, the active phase and elapsed time, and updates until the refresh completes or fails. The Impact Scanner waits for an already-running refresh before starting its scan.

## Watchlist sorting and mobile layout

The Critical / High / high-EPSS watchlist can be sorted by EPSS or CVSS from high to low or low to high. Sorting is applied before pagination. Typography, metrics and table overflow adapt to narrow mobile screens.


## Team-level data visibility

Team users receive dashboard results, Product Inventory, on-premises inventory, products, related advisories and remediation audit events only for the team IDs assigned to their account. Direct access to another team's finding by ID is denied. Admin and Super Admin can view all teams. Team inventory writes are merged without overwriting other teams' records.

## Shared feed-refresh status

A single server-side feed-refresh status is available to all authenticated users. A refresh already in progress returns an informational response rather than a conflict error. The dashboard displays who started the refresh, the active phase and elapsed time, and updates until the refresh completes or fails. The Impact Scanner waits for an already-running refresh before starting its scan.

## Watchlist sorting and mobile layout

The Critical / High / high-EPSS watchlist can be sorted by EPSS or CVSS from high to low or low to high. Sorting is applied before pagination. Typography, metrics and table overflow adapt to narrow mobile screens.
