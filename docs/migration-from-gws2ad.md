# Moving from GWS2AD to AnyDirectory

AnyDirectory is the next version of GWS2AD. It is the same app, refactored, with a new
interface and room for more directories. **An existing install keeps working.** Nothing
needs to be renamed, re-entered or re-paired.

## What happens on the first start

1. **Your files stay where they are.** The database (`gw2ad.db`), encrypted settings
   (`secrets.json.enc`), `.env`, `connection_mode.json`, `keys/`, `branding/`, logs and
   certificates are read from the same place as before (next to `app.py`), unless you set
   `ANYDIRECTORY_DATA_DIR`.
2. **A backup is made.** Before the database is changed it is copied to
   `gw2ad.db.pre-v2.bak` in the same folder.
3. **The database is upgraded to version 2.** In one numbered step it:
   - adds the `integrations`, `sync_rules` and `schema_meta` tables;
   - creates two integrations from your existing settings: **Google Workspace** (named
     after your domain) and **Active Directory** (named after your base DN). Both still
     read their settings from `secrets.json.enc`, exactly as before;
   - creates one sync rule, **Google Workspace to Active Directory**, one-way, which is
     what GWS2AD always did;
   - adds `integration_id` and `rule_id` columns to the audit log, and `rule_id` to the
     ignore list. Every ignored item you had is attached to the default rule.

   The upgrade runs once. Starting the app again does nothing more.
4. Accounts, roles, two-step pairings, recovery codes, lockouts, sessions, the audit log,
   the ignore list and its notes, the logo and the password reset page are unchanged.

To undo: stop the app, put `gw2ad.db.pre-v2.bak` back as `gw2ad.db`, and run the previous
GWS2AD version. (A database upgraded to version 2 is not understood by GWS2AD.)

## Names that changed

| Before | Now | Old name still works? |
|---|---|---|
| `GWS2AD_HOST`, `GWS2AD_PORT` | `ANYDIRECTORY_HOST`, `ANYDIRECTORY_PORT` | Yes |
| `GWS2AD_OWNER_USERNAME`, `GWS2AD_OWNER_PASSWORD` | `ANYDIRECTORY_OWNER_USERNAME`, `ANYDIRECTORY_OWNER_PASSWORD` | Yes |
| (none) | `ANYDIRECTORY_DATA_DIR`, `ANYDIRECTORY_CERT_DIR` | New, optional |
| `/dashboard` | `/overview` | `/dashboard` still opens the Overview |

File names (`gw2ad.db`, `secrets.json.enc`) were kept on purpose so nothing has to move.

## Interface changes

The single dashboard became four pages in the side navigation (icons on the left; the name shows on hover):

| Page | What moved there |
|---|---|
| **Overview** | Sync status, Refresh, Preview sync, totals, a directory preview, recent sync activity and pending changes |
| **Directory** | Everything that adds, edits or deletes users, groups and OUs, for every connected directory, with search, filters and paging |
| **Integrations** | Connections, Test connection, enabling or disabling them, and sync rules |
| **Activity** | The audit log, with filters, details and a CSV export (new permission: **View activity**) |

Help (How It Works) and Settings are still there, as the **?** and gear icons. The sync
preview, Keep / Stop ignoring, the typed confirmation for deletions, temporary passwords
shown once, and the email switch work as before, inside the sync dialog.

Active Directory can be changed directly on the Directory page, even though it is the
destination of the default sync rule. Users, groups and OUs created only in AD are put on the
rule's ignore list so the sync does not delete them. Changes to items that also exist in Google
Workspace may be set back by the next sync, so change those in Google.

## For scripts that call the API

- Every `POST`, `PUT`, `PATCH` and `DELETE` under `/api/` now needs the header
  `X-CSRF-Token` with the token from the page's `<meta name="csrf-token">`. Requests
  without it get `403`. `GET` requests are unchanged.
- The original routes (`/api/users`, `/api/groups`, `/api/sync-status`, `/api/sync-preview`,
  `/api/sync`, `/api/ignored-items`, ...) still work and act on the default sync rule.
  `/api/sync-preview`, `/api/sync` and the ignored-items routes accept an optional
  `rule_id`.
- New routes are under `/api/v2/` (integrations, rules, directory, activity). See
  [integrations.md](integrations.md).

## Moving to Docker

See [docker.md](docker.md). Copy `gw2ad.db`, `secrets.json.enc`, `connection_mode.json`,
`keys/`, `branding/` and (if you want them) `logs/` and `data_backup/` into the data
volume, `cert.pem` and `key.pem` into the certificate volume, and pass the `SECRETS_KEY`
from your old `.env`. The upgrade above runs on the first start.
