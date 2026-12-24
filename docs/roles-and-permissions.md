# Roles and permissions

Who can sign in, and what each person can do, is decided by the rules in `permissions.py`. That file has no web or database code,
so the rules are tested on their own (`tests/test_permissions.py`) and again through the real pages (`tests/test_accounts_flow.py`).

## Roles

| Role | How many | What it can do |
|---|---|---|
| **Owner** | Exactly one. The database itself refuses a second | Everything. Cannot be deleted, deactivated, demoted or edited by anyone, including the Owner. The only one who can switch Demo / Live, add, change or remove integrations and sync rules (each change also asks for the Owner's current 6-digit code), and turn on the Admin switches below |
| **Admin** | Any number | Everything in Directory and sync, plus connection tests and the Activity log: users, groups, OUs, sync (a "super user" of the data). **Accounts and Roles in Settings are hidden** unless the Owner turns on a switch |
| **Custom** | Any number | Only the permissions ticked for that one account |
| **Named role** | Any number | A reusable set of permissions you create (for example "Help Desk"). Anyone in it gets exactly its permissions, and editing the role updates everyone in it at once |

### The two Admin switches

Both are **off** when an Admin is created and only the Owner can change them.

| Switch | Lets that Admin |
|---|---|
| **Can manage admins** | See, add, edit and delete other Admin accounts |
| **Can manage staff** | See, add, edit and delete Custom and named-role accounts, and manage Roles |

"Staff" means anyone who is not an Admin or the Owner.

## Permissions

| Permission | Allows |
|---|---|
| Add users | Create new Google Workspace users |
| Edit users | Change a user's name, password, groups and OU |
| Delete users | Delete users from Google Workspace |
| Add groups | Create groups |
| Edit groups | Change a group, including who is in it |
| Delete groups | Delete groups from Google Workspace |
| Preview sync | See what a sync would change (look only). Also lets you read Settings > Ignore list |
| Run sync | Apply a sync to AD. Includes changing the ignore list (Keep, Stop ignoring, editing notes) and the email on/off setting. Implies Preview sync |
| View activity | Open the Activity page: the audit log, its details and its CSV export |

### What only the Owner and Admins can do

These are not ticked per person; they follow the role.

| Action | Owner | Admin | Others |
|---|---|---|---|
| Add, edit, remove integrations; add, edit, remove sync rules; turn an integration or its sync back on | Yes, with a fresh 6-digit code | No | No |
| Turn an integration or its sync **off** | Yes (no code: it only stops things) | No | No |
| Test a connection (read-only) | Yes | Yes | No |
| Add or remove OUs on the Directory page | Yes | Yes | No |
| Export the directory as CSV | Yes | Yes | No |

Every writable directory can be changed on the Directory page by anyone with the matching permission, including a sync destination (Active Directory by default).

**Directory administrator accounts are the Owner's alone.** Google Workspace super admins and delegated admins, Active
Directory accounts AD protects (`adminCount=1`, members of Domain Admins, Administrators and the other built-in admin
groups) and those groups themselves can be changed or deleted only by the **Owner**, not by Admins or any role. A new
password for a super admin would be the whole Google tenant, more power than any role is given. The server checks the
account in the directory before every edit, password change and delete, on every route, and refuses if the directory
cannot be asked. An alias or user ID is checked as the account it names. A Google group is checked as the AD group the
sync writes for it, so a group named like Domain Admins, or renamed to that, is the Owner's too. When a Google connection
syncs to more than one AD, every one of them is asked. The password reset page
refuses these accounts for the same reason.

The error always says what and why, in the same words on every route:

| Answer | Example |
|---|---|
| 403, protected | Nothing was changed: maria@example.com is in the Active Directory group Domain Admins. Only the Owner can change or delete administrator accounts. |
| 404, unknown group | Nothing was changed: team@example.com is not the main address of a group here (use the group's main email address, or refresh the page if the group is new). |
| 502, not checked | Nothing was changed: Active Directory could not be asked whether maria@example.com is an administrator account (the base DN ... was not found in Active Directory; check the base DN in the AD settings). Try again, or ask the Owner. |

**The sync leaves protected AD accounts and groups alone**, for everyone. It never deletes an administrator account,
however its Google account disappeared (deleted in Google's own console, or while a sync rule was off). It asks AD
again just before each delete, and an address that belongs to more than one AD account is never deleted (AD does not
keep `mail` unique, so "the first match" could be someone else). It never changes
a protected group's members or description and never deletes it. The preview lists them under *Left alone: protected
in ...* with the reason. Change them in AD itself. Items created only in a destination go on that sync rule's ignore list. Microsoft Entra ID and LDAP connections are read-only in this version.

Everyone who can sign in can **view** the Overview and Directory. Buttons a person cannot use are hidden, and the server refuses the request
anyway if someone calls the API directly. That is tested for every account type against every route.

Managing accounts is never a permission a role can hold; it comes only from being the Owner or an Admin with the matching switch.

## Rules that cannot be bent

- Nobody can give a permission they do not have themselves.
- Nobody can edit or delete their own account's role, and nobody can touch the Owner.
- An Admin with **only** "manage staff" cannot see or change other Admins; one with **only** "manage admins" cannot see or change staff.
- A role that people still use cannot be deleted. Move them first.
- Role names cannot be `owner`, `admin` or `custom`.
- Deactivating an account ends its live session immediately.

## Creating accounts

Settings > Accounts > New account. Whoever creates an account **types the password twice**: there are no temporary passwords for admin accounts.
The new person must set up two-step verification at their first sign-in and cannot use anything until they do.

## Sensitive actions ask for your code

Creating, editing, deleting or resetting an account, changing a role, changing the Demo / Live mode and similar actions need **your own** current 6-digit code,
so a stolen browser session cannot quietly make them. Each code works once.

## Usernames and email

People can change their own username and email under Settings > Profile, but only by giving their current password. Username rules: 3 to 40
letters, numbers, dots, dashes, underscores. A name that appears in the activity history cannot be taken by someone else, so old log entries
can never look like they belong to a new person. The Branding tab (logo and name for the password reset page) is Owner only. Email is a contact detail only: it is not verified and not used for password recovery.

## Locked out?

- Wrong password five times, or wrong two-step code five times: locked for 15 minutes. An Owner or manager can unlock early (Settings > Accounts > the person > Unlock).
- Lost phone **and** recovery codes: someone with server access runs `python reset_2fa.py <username>`; they set it up again at next sign-in.
- Locked out as the Owner with nobody else able to help: `python unlock_account.py <username>` on the server.

Both tools need access to the server, ask for no password because of that, and write to the audit log.
