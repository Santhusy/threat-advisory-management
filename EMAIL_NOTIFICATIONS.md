# Email Notifications and Admin Reminders

This release contains only two email features.

## 1. Automatic affected-component email

When an impact scan finds a Product Inventory component with the verdict **IMPACTED** or **LIKELY IMPACTED**, the application can automatically email its responsible owner.

The recipient is resolved from the existing inventory/product ownership:
1. Product SPOC, when configured.
2. Otherwise, Team SPOC.
3. Otherwise, the inventory Owner field when it matches an active application user.

No Admin has to assign the advisory, approve an email draft or manually trigger the automatic email. The email includes the advisory/CVE, product, component, inventory version, environment, impact verdict, priority and source reference.

The same finding is not emailed repeatedly on every scan. If it is no longer affected and is later detected as affected again, a new email can be generated.

**VERIFY MATCH** and **NOT AFFECTED** findings do not trigger this email.

## 2. Admin manual reminders

An Admin can send a custom reminder to either:
- One active user, or
- One team (all active team members with email addresses).

Select one recipient type, enter the subject/message and send the reminder. The application uses the configured SMTP service.

## 3. ON/OFF controls

Open **Notifications & Reminders** as an Admin. There are two independent switches:

| Control | Default | Purpose |
|---|---|---|
| Automatic affected-component emails | OFF | Turns automatic emails for IMPACTED / LIKELY IMPACTED findings on or off |
| Admin manual reminders | OFF | Allows or disables Admin-initiated reminder emails |

The two controls do not depend on each other. Disabling one does not disable the other.

## 4. SMTP requirement

A Super Admin must configure SMTP under **User Management → Authentication & Email Configuration** and successfully send a test email before these features can deliver messages.

If SMTP is not configured, queued emails remain pending and can be delivered once SMTP is configured and the relevant feature is enabled.

No Google SSO configuration is required for email notifications.

## Not included in this release

Advisory assignment emails, reassignment emails, status/comment notifications, scheduled due-date reminders, SLA controls, the new Audit Trail module, dashboard SLA widgets, Reports and Jira/ServiceNow integrations are not included.
