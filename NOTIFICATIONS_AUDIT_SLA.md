# Notifications, Reminders, Audit Trail and Reporting

This release adds configurable notification and remediation tracking features to the Threat Advisory Management Platform.

## Initial setup

1. A Super Admin configures SMTP under **User Management → Authentication & Email Configuration** and uses the test-email action to confirm the mail server settings.
2. An Admin opens **Notifications & Audit**.
3. The global **Enable email notifications** switch is OFF by default. Enable it only when email delivery is ready.
4. Enable each event separately. Events are also OFF by default.
5. Save the configuration.

Notification settings are stored with the application data. SMTP credentials continue to be managed by the existing protected authentication/email configuration.

## Supported email events

- Advisory assignment and reassignment.
- Remediation status changes.
- A progress comment or notes update.
- Upcoming remediation due-date reminders.
- Recurring overdue reminders.
- Manual reminders sent by an Admin.

An email contains the advisory identifier, product/component details when available, priority, status and due date. Notification delivery is skipped when the master switch or relevant event switch is OFF, or when the recipient account is inactive or has no email address.

## Manual reminders

From **Notifications & Audit → Send a manual reminder**, an Admin can target an individual user, a team, a selected advisory, or matching active findings and include a custom message.

Manual reminders require both the global notification switch and the **Allow Admin to send manual reminders** event switch to be enabled.

## Reminder timing and SLA defaults

The initial values are configurable:

| Setting | Default |
|---|---:|
| Remind before due date | 3 days |
| Repeat overdue reminder | Every 3 days |
| Critical remediation SLA | 7 days |
| High remediation SLA | 15 days |
| Medium remediation SLA | 30 days |
| Low remediation SLA | 60 days |

When a finding is assigned and has no due date, the platform calculates one using the configured priority SLA. Admins can adjust the due date from Impact Results.

The background process checks the notification outbox every 30 seconds and evaluates scheduled reminders hourly. Email delivery retries temporary failures up to three attempts with backoff. Notifications are recorded with statuses such as Pending, Sending, Sent, Blocked and Failed; Admins can retry failed or blocked entries.

## Audit Trail

The **Audit Trail** under **Notifications & Audit** records remediation changes, notification setting changes and manual reminder activity. Records include the actor, role, activity, affected record, before/after values where available, and timestamp. Admins can search and export the available audit records as CSV.

The audit trail is append-oriented in the application workflow. It is not a replacement for infrastructure-level or database audit logging.

## Dashboard

The dashboard adds:
- Open Critical/High findings.
- Overdue remediation.
- Findings due soon.
- A calculated within-SLA percentage for active findings that have a due date.

These are calculated from the current Impact Results records and assigned due dates.

## Reports

The **Reports** module provides filters for team, remediation status and priority, summary counts, a findings table, CSV export and browser print (which can be saved as PDF).

Jira and ServiceNow ticket creation/status synchronisation, scheduled report delivery, and advanced management trend reporting are not included in this release.

## Deployment and operational notes

- Configure SMTP and send a test email before enabling notifications.
- Keep the application's database/data directory on persistent storage and back it up.
- The notification worker and reminder scheduler run inside the application process. For a multi-instance deployment, run a single scheduler/worker instance to avoid duplicate reminder processing; a distributed lock/queue integration is not included here.
- Real SMTP delivery and Google Workspace authentication must be tested in the target AWS environment after credentials, callback URLs, network rules and persistent storage are configured.
- The existing automated test suite validates the build and baseline application checks; it does not prove live mail delivery or multi-instance scheduling behaviour.
