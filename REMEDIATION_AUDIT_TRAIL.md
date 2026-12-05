# Remediation Audit Trail

The audit trail extends the existing Impact Results workflow and does not add a separate advisory-assignment or notification module.

Events include finding identification, automatic owner assignment, reassignment, acknowledgement, status updates, patch details submitted, patch verification, reopening and Product Inventory version changes. Events include the finding/component, product, environment, team, actor, timestamp and relevant before/after values. The existing finding-details timeline displays the history.

Existing findings receive an Assignment tracking started event when audit tracking is first enabled. The application does not invent a historical assignment timestamp when it was not previously stored.

Patch Applied represents a team-reported remediation. Verified Patched is the separate result of the existing inventory/advisory verification logic.

The audit trail is application history for operational traceability. It is not a cryptographically tamper-proof or externally immutable archive; formal audit evidence should be forwarded to a separately controlled immutable log store.

## Dashboard lifecycle view

The Latest Impact Findings table provides an expand control on each row. Expanding a finding shows its chronological remediation events inline, including automatic owner assignment and the recorded assignment rationale, acknowledgement, status changes, team comments, reported patch version, Product Inventory version changes, patch verification, reopening and closure. Terminal status transitions are recorded as Finding closed; a later transition back to an active status is recorded as Finding reopened. The view uses the role-scoped audit history already returned for the signed-in user. Existing assignments without an original timestamp continue to show Assignment tracking started rather than an invented historical date.
