# Email Notifications and Admin Reminders

This feature supports only automatic affected-component emails and Admin-sent reminders. A single Admin setting enables or disables both.

## Automatic affected-component email

When an impact scan identifies a Product Inventory component as **IMPACTED** or **LIKELY IMPACTED**, the application automatically emails its responsible owner.

The recipient is resolved from existing inventory/product ownership:
1. Product SPOC, when configured.
2. Otherwise, Team SPOC.
3. Otherwise, the inventory Owner field when it matches an active application user.

No Admin has to assign the advisory, approve an email draft or manually trigger the automatic email. The email includes the advisory/CVE, product, component, inventory version, environment, impact verdict, priority and source reference.

The same finding is not emailed repeatedly on every scan. If it is no longer affected and is later detected as affected again, a new email can be generated. **VERIFY MATCH** and **NOT AFFECTED** findings do not trigger this email.

## Admin manual reminders

An Admin can send a custom reminder to either one active user or one team (all active team members with email addresses). Select one recipient type, enter the subject/message and send the reminder. Manual reminders do not require an advisory assignment.

## Single ON/OFF control

Open **Notifications & Reminders** as an Admin. The **Enable email notifications** switch controls both automatic affected-component emails and Admin-sent reminders. It is **OFF by default**.

| Setting | What happens |
|---|---|
| **Enabled** | When an impact scan identifies an IMPACTED / LIKELY IMPACTED component, an email is sent to its resolved owner. Admins can also send manual reminders. |
| **Disabled** | Impact scans continue and findings remain visible in Impact Results, but automatic emails and manual reminders are not sent. Pending emails are blocked. |

The setting does not change vulnerability scanning, impact assessment or the findings shown in the application.

## SMTP requirement

A Super Admin must configure SMTP under **User Management → Authentication & Email Configuration** and successfully send a test email before these features can deliver messages.

If SMTP is not configured, email delivery remains pending until SMTP is configured and the email setting is enabled. If the Admin turns email notifications off, queued pending emails are blocked.

## Not included

Advisory assignment emails, reassignment emails, status/comment notifications, scheduled due-date reminders, SLA controls, a new Audit Trail module, dashboard SLA widgets, a separate Reports page and Jira/ServiceNow integrations are not part of this notification feature.
