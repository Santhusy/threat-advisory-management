The dashboard High-risk CVE / EPSS watchlist displays totals based on unique CVE/advisory IDs: tracked advisories, high-risk IDs, Critical, High, CISA KEV and records with an EPSS score. The component/product rows remain separate for inventory context, so row counts may be higher than unique-CVE counts. CISA KEV is also included in Critical priority.

The manual Impact Scanner action first calls the integrated feed refresh, which fetches enabled built-in and configured threat sources and attempts the scheduled EPSS synchronization, then runs the impact scan against the refreshed advisory data. The EPSS full dataset retains its existing daily synchronization policy; a manual scan does not force a full EPSS dataset download every time.


## Watchlist filtering and pagination

The High-risk CVE / EPSS watchlist includes only Critical / High CVSS, CISA Known Exploited Vulnerabilities (KEV), or records whose EPSS score meets the configured high-EPSS threshold. Other lower-priority entries are excluded. EPSS is a predicted exploitation-probability score; CISA KEV is the confirmed-known-exploited signal. The list is paginated with Previous / Next controls.

## Latest Impact Findings team filter

A team dropdown filters the Latest Impact Findings table to All teams or one selected team. The table shows how many currently displayed findings match the selection. Changing the filter collapses any expanded row timelines.
