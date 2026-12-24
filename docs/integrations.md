# Integrations and sync rules

An **integration** is one connection to one directory: a Google Workspace domain, an
Active Directory domain, a Microsoft Entra ID tenant or an LDAP server. A **sync rule**
makes one integration (the destination) follow another (the source).

Open **Integrations** (the plug icon) in the side navigation. Anyone can see the cards. Only the **Owner** can add,
change or remove integrations and rules, and each change asks for the Owner's current
6-digit code. The Owner and Admins can run **Test connection**.

## What each provider can do

| Provider | Status | Reads | Writes | Sync | Notes |
|---|---|---|---|---|---|
| Google Workspace | Read and write | Users, groups, org units | Users, groups, members, passwords | Source | Org units are read-only (the delegated scope cannot change them) |
| Active Directory | Read and write | Users, groups, OUs | Users, groups, members, passwords, empty OUs | Destination | LDAPS only. Can be changed directly on the Directory page even while it is a sync destination (see below) |
| Microsoft Entra ID | **Read-only** | Users, groups, administrative units | None | No | Administrative units are shown as administrative units, never as OUs |
| LDAP directory | **Read-only** | Users, groups, OUs | None | No | LDAPS or StartTLS only, with certificate checks. Plain LDAP is refused |

What a provider cannot do is hidden or explained on the Directory page, and the server
refuses it anyway (`409`, with the reason) if someone calls the API directly.

With **All directories** chosen, the Directory page shows each user, group and OU once, with an icon
for every directory it is in. They are matched the way the sync pairs them: users by email; groups by
email, or by the name the sync gives a Google group in AD (spaces and special characters removed);
OUs by their path (Google `/Staff` is `/Staff` under the AD base DN). Something found in only one
directory, such as AD's `Users` and `Groups` OUs, has a row of its own. The menu on a row names the
directory each Edit or Delete acts on.

### Adding a user or group to several directories

**Add user** and **Add group** offer **All directories** or one directory, Active Directory included.
All directories means every connection that can take the new account. An Active Directory that a
sync rule copies from a chosen Google Workspace gets the account in the same step, never twice.
Read-only connections (Entra ID, LDAP) and disabled ones are listed greyed out with the reason.

- Every chosen directory is checked first. If the account already exists in any of them, or one
  cannot be reached, nothing is created anywhere.
- The directories are then written one after another. If one fails after another succeeded, the
  message says exactly where it was created and where it was not. What was created is not
  removed automatically.
- With more than one Google Workspace included, the account goes to the top-level org unit and no
  groups are chosen; set those per directory afterwards.
- Created directly in a sync destination (for example AD only), the account goes on that rule's
  **ignore list** (Settings > Ignore list), so the next sync does not delete it for missing from
  the source. Remove it from the list to let the sync manage it again.
- Edits and deletes work directly in every writable directory. In a sync destination the message
  says what the next sync may do: names and members of items that also exist in the source can be
  set back, and an item deleted only in the destination comes back if the source still has it.
- The server accepts only connections this person may create in (`POST /api/v2/directory/many/<users|groups>`
  with `targets`), and each directory gets its own Activity entry.

The first Google Workspace and Active Directory integrations are the ones from the original
setup. They read their settings from `secrets.json.enc` (change them with
`python setup_secrets.py --live`), the password reset page uses them, and they cannot be
removed, only disabled.

## Demo and Live

In **Demo mode** every integration uses sample data and nothing connects anywhere. The two
original integrations use the full demo directory (sync works on it). Integrations you add
in Demo mode show fixed, read-only sample data and are labeled *Demo (sample data)*; they
cannot take part in a sync.

In **Live mode** an added integration shows *Not verified* until a connection test passes,
and a sync rule using it cannot run until then. A failing connection shows *Unreachable*,
with the reason. Nothing is ever shown as connected unless a real test passed.

## What each one needs (least privilege)

**Google Workspace:** a service account with domain-wide delegation for
`admin.directory.user`, `admin.directory.group` and `admin.directory.orgunit.readonly`, and
a super admin for it to act as. The key file stays on the server, in the `keys` folder; it
never passes through the browser. See [going-live.md](going-live.md).

**Active Directory:** a service account delegated on the base DN only, allowed to create and
delete user and group objects, write user attributes, reset passwords and delete OU objects.
LDAPS on port 636 with certificate checking on (turn it off only in a lab).

**Microsoft Entra ID:** an app registration with **application** permissions
`User.Read.All` and `Group.Read.All` (and `AdministrativeUnit.Read.All` to see
administrative units), with admin consent, and a client secret. AnyDirectory uses the
client-credentials flow over HTTPS to `login.microsoftonline.com` and
`graph.microsoft.com` only, with normal certificate checking. It follows Graph's next-page
links only on `graph.microsoft.com`, and stops after 50 pages. The access token is kept in
memory only.

**LDAP:** a read-only bind account that can search the base DN. Anonymous binds are not
used.

## Secrets

Passwords and client secrets typed into **Add integration** or **Settings** are encrypted on
the server (Fernet, with a key derived from `SECRETS_KEY` just for integration secrets) and
are never sent back to the browser, written to logs or put in the audit log. The settings
drawer shows only "saved"; leave the box empty to keep the saved value. Changing a
connection's settings clears its last test result.

## Sync rules

- **One-way only.** The source is the source of truth; the destination follows it.
- **One rule per destination**, and **a destination can never be a source.** So two rules
  cannot undo each other or loop.
- Only providers that support it can be sources (Google Workspace) or destinations (Active
  Directory) in this version.
- **New rules start turned off.** Preview, then turn on (with the Owner's code).
- Schedule: **manual**. Someone with **Run sync** previews and applies. Scheduled runs are
  future work.
- Conflict policy: **source wins**. Each rule has its own Ignore list ("Keep").
- Removing a rule asks for confirmation and says how many kept items go with it.
  Nothing in either directory is changed.
- Removing an integration is refused while a sync rule uses it.

If one directory changes and another fails (for example a password set in Google but not in
AD), AnyDirectory says exactly what happened and never reports full success or a rollback
it did not do.

## API

All under `/api/v2/`, signed in, with the `X-CSRF-Token` header on every write.

| Route | Who | What |
|---|---|---|
| `GET provider-types` | anyone signed in | The providers, their fields (no values) and permissions |
| `GET integrations` | anyone signed in | Integrations and rules. Settings only for the Owner; secrets never |
| `GET integrations/<id>` | anyone signed in | One integration, same rules as the list |
| `POST integrations` | Owner + code | Add `{provider, name, config, code}`. The provider must be one of the listed keys |
| `PUT / DELETE integrations/<id>` | Owner + code | Change or remove |
| `POST integrations/<id>/test` | Owner, Admin | Read-only connection test |
| `POST integrations/<id>/state` | Owner (code to turn on) | `{enabled}` or `{sync_enabled}` |
| `POST / PUT / DELETE rules[/<id>]` | Owner + code | Sync rules |
| `GET sync/health` | anyone signed in | In sync / Out of sync / Syncing / Sync failed / Unknown per rule |
| `GET directory/summary`, `directory/<users\|groups\|ous>` | anyone signed in | Combined lists, with the provider on each row |
| `GET directory/<id>/capabilities`, `directory/<id>/org-units`, `directory/<id>/groups/<group>/members` | anyone signed in | What one integration can do, its OUs, one group's members |
| `POST / PUT / DELETE directory/<id>/<kind>[/<object>]` | by permission | Writes, checked against the permission, the provider's capabilities and the sync-destination block. Directory administrator accounts: Owner only |
| `POST directory/many/<kind>` | by permission | Create one user or group in several integrations at once; reports each result |
| `GET directory/export.csv` | Owner, Admin | Directory export (audited) |
| `GET activity`, `activity/<id>`, `activity/export.csv` | View activity | The audit log (secrets removed; the export has no details column and is safe to open in a spreadsheet) |

## Adding a provider

1. Write a subclass of `providers.base.DirectoryProvider` in `providers/<name>.py`.
   Implement `capabilities()` (a set of `Cap` values) and the methods for what it declares:
   `test_connection()` (read-only, returning a `ConnectionResult`), `list_users()`,
   `list_groups()`, `list_ous()`, and any writes. Return the `DirectoryUser`,
   `DirectoryGroup` and `DirectoryOU` dataclasses. Raise `ProviderError` with a plain
   sentence when the directory refuses something; never put a secret in the message.
2. Add demo data for it in `providers/demo_fixtures.py`, and return it when
   `self.demo` is true. Demo code never opens a connection.
3. Add one `ProviderType` entry in `providers/registry.py`: its key, name, icon, status
   (`read_only` until writes are implemented and tested), fields (mark secrets with
   `secret=True`), the permissions it needs, and a `validate(config, secrets)` function that
   returns plain-sentence problems.
4. Add an icon to `static/icons.svg` (and to the icon maps in `static/js/app.js`).
5. Write tests against recorded answers or an in-memory server, like the Entra ID and LDAP
   checks in `tests/test_anydirectory_flow.py`.

The pages, the API, validation, encrypted secrets, capability checks and the audit log come
from the registry; nothing else needs to change for a read-only provider. Writes also need
an entry in `_dispatch` in `blueprints/api.py`; a sync destination also needs a sync engine
for it.

## Future work

- Writes for Entra ID and LDAP, and Entra ID as a sync source or destination.
- Scheduled sync runs, per rule.
- More than one source per destination (merge rules), and other conflict policies.
- Bulk actions on the Directory page.
- Org unit changes in Google Workspace (needs the full `orgunit` scope).
