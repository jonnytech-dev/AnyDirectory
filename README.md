<img alt="anydirectory: every directory, one place. Shown next to the AnyDirectory Overview page in Demo mode" src="docs/readme/cover.png" width="100%">

<p align="center">
  <b>One admin app for all your user directories.</b><br>
  See and manage users, groups and OUs in Google Workspace, Active Directory, Microsoft Entra ID and LDAP.<br>
  Keep Active Directory matching Google Workspace, with a preview before anything changes.
</p>

<table align="center">
  <tr>
    <td align="center" width="25%"><h3>4</h3>kinds of directory<br><sub>2 read and write, 2 read-only</sub></td>
    <td align="center" width="25%"><h3>0</h3>changes before you approve<br><sub>every sync is previewed first</sub></td>
    <td align="center" width="25%"><h3>2-step</h3>sign-in for everyone<br><sub>authenticator app, no exceptions</sub></td>
    <td align="center" width="25%"><h3>14</h3>automated test suites<br><sub>run them yourself in one command</sub></td>
  </tr>
</table>

<p align="center">
  <img alt="Python 3.10 or newer" src="https://img.shields.io/badge/Python-3.10%2B-3d3d44?labelColor=232326&logo=python&logoColor=white">
  <img alt="Runs in Docker" src="https://img.shields.io/badge/Docker-ready-3d3d44?labelColor=232326&logo=docker&logoColor=white">
  <img alt="Self-hosted" src="https://img.shields.io/badge/self--hosted-yes-3d3d44?labelColor=232326">
  <a href="LICENSE"><img alt="Free to use license" src="https://img.shields.io/badge/license-free_to_use-3d3d44?labelColor=232326"></a>
</p>

<p align="center">
  <a href="#try-it-in-5-minutes"><img alt="Try it in 5 minutes" src="https://img.shields.io/badge/Try_it_in_5_minutes-FF716D?style=for-the-badge"></a>
  <a href="#run-it-with-docker"><img alt="Run it with Docker" src="https://img.shields.io/badge/Run_with_Docker-232326?style=for-the-badge&logo=docker&logoColor=white"></a>
  <a href="#documentation"><img alt="Documentation" src="https://img.shields.io/badge/Docs-232326?style=for-the-badge"></a>
</p>

<table>
  <tr>
    <td width="33%" valign="top">
      <b>Everyone in one list</b><br>
      Users and groups from every connected directory on one page. Someone who is in several directories is
      shown once, with a logo for each directory they are in.
    </td>
    <td width="33%" valign="top">
      <b>Nothing changes by surprise</b><br>
      Every sync shows you exactly what it will create, change or delete. Nothing happens until you press
      <b>Confirm</b>, and deletes need you to type a confirmation.
    </td>
    <td width="33%" valign="top">
      <b>Safe by default</b><br>
      Two-step sign-in, roles, an audit log, encrypted settings and no passwords in logs. It starts in
      <b>Demo mode</b> with made-up people, so you can try it without touching a real system.
    </td>
  </tr>
</table>

> [!NOTE]
> AnyDirectory is the new name for **GWS2AD**. An existing GWS2AD install upgrades itself in place: your settings,
> accounts and history are kept. See [Moving from GWS2AD](docs/migration-from-gws2ad.md).

## What is it?

Many organizations keep their people in more than one place:

- **Google Workspace** for email, Drive and Docs.
- **Active Directory (AD)** for signing in to Windows computers, file servers and printers.
- Sometimes **Microsoft Entra ID** (formerly Azure AD) or another **LDAP** directory too.

Without help, an admin adds every new person, group and password change in each place by hand.
AnyDirectory puts them all on one set of pages, lets you make changes from there, and keeps Active Directory in step
with Google Workspace:

1. You add or change someone in Google Workspace (or on AnyDirectory's **Directory** page).
2. AnyDirectory shows you a **preview** of what it would change in Active Directory.
3. You read it and press **Confirm**. Active Directory now matches Google.

## Features

| | |
|---|---|
| **Overview** | Your organization's name and logo, every connected directory and its status, whether AD is in sync, totals, recent activity and pending changes. |
| **Directory** | Users, groups and OUs from every directory in one table. Search, filter, export to CSV, and add, edit or delete where the directory allows it. Set passwords and change group members. |
| **Sync with preview** | One-way sync from Google Workspace to Active Directory. Read the preview, keep anything you don't want removed, then confirm. |
| **Integrations** | Add and test connections, see what each one can do, turn them on or off, and manage sync rules. |
| **Activity** | A searchable log of sign-ins, connection tests, changes, syncs and password events, with a CSV export. Passwords, codes and keys are never recorded. |
| **Roles** | One Owner, Admins, and your own roles (such as "Help Desk") that can only do what you allow. The server checks every action, not just the buttons. |
| **Two-step sign-in** | Everyone uses an authenticator app. Lockouts, recovery codes and automatic sign-out are built in. |
| **Password reset page** | A separate page where staff reset their own password with a code sent to their work email. It sets the new password in Google and AD at once. |
| **Branding** | Add your organization's name and logo. They show on the Overview, the top bar and the password reset page. |
| **Docker** | A small, locked-down image with a health check. No secrets are stored inside it. |

### Supported directories

| Directory | Read | Make changes | Sync |
|---|:-:|:-:|:-:|
| Google Workspace | ✅ | ✅ | Source |
| Active Directory (over secure LDAPS) | ✅ | ✅ by the sync | Destination |
| Microsoft Entra ID | ✅ | — | — |
| LDAP (over LDAPS or StartTLS) | ✅ | — | — |

While Active Directory is the sync destination, you change people in Google Workspace and the sync carries it over
(passwords set in AnyDirectory go to both). Entra ID and LDAP are **view only** in this version. A directory that isn't set up shows as **Not connected**.
The app never pretends a connection works.

## Screenshots

All screenshots use Demo mode's made-up organization (`example.com`). None of it is a real person or network.

<table>
<tr>
<td width="50%" valign="top"><img src="docs/screenshots/anydirectory/directory.png" alt="Directory: every user listed once, with a logo for each directory they are in"><br><sub><b>Directory.</b> Each person once, with a logo for every directory they are in.</sub></td>
<td width="50%" valign="top"><img src="docs/screenshots/anydirectory/sync-preview.png" alt="The sync preview with counts, deletes first and Keep buttons"><br><sub><b>Sync preview.</b> See every change before it happens.</sub></td>
</tr>
<tr>
<td width="50%" valign="top"><img src="docs/screenshots/anydirectory/integrations.png" alt="Integrations: Google Workspace and Active Directory cards and the sync rule"><br><sub><b>Integrations.</b> Connections, what they can do, and sync rules.</sub></td>
<td width="50%" valign="top"><img src="docs/screenshots/anydirectory/activity-detail.png" alt="Activity: audit log with a detail panel"><br><sub><b>Activity.</b> Filters, details and a CSV export.</sub></td>
</tr>
<tr>
<td width="50%" valign="top"><img src="docs/screenshots/anydirectory/sign-in.png" alt="The sign-in page"><br><sub><b>Sign in</b>, then two-step verification for everyone.</sub></td>
<td width="50%" valign="top"><img src="docs/screenshots/anydirectory/password-reset.png" alt="The four steps of the self-service password reset page"><br><sub><b>Password reset page.</b> Email, code, new password, done.</sub></td>
</tr>
</table>

## Try it in 5 minutes

Demo mode is a safe practice run. It uses made-up data, so nothing real is touched and you don't need any Google or
Active Directory details. You need **Python 3.10 or newer** on Windows, macOS or Linux.

**1. Download it and install what it needs**

```bash
git clone https://github.com/jonnytech-dev/AnyDirectory.git
cd AnyDirectory

python -m venv venv
# Windows:      venv\Scripts\activate
# macOS/Linux:  source venv/bin/activate
pip install -r requirements.txt
```

**2. Create your admin login**

```bash
python setup_secrets.py
```

It asks for a username and password. This becomes the **Owner** account, which can do everything.

**3. Start the app**

```bash
python app.py
```

Open **http://localhost:5000** in your browser.

**4. Sign in and turn on two-step sign-in**

Sign in as the Owner. The app asks you to scan a QR code with an authenticator app (Google Authenticator,
Microsoft Authenticator, Authy, 1Password and others), type the 6-digit code, and save your recovery codes.

**5. Try a sync**

You land on the **Overview**, full of sample people. Click **Preview sync**, read the preview, and press **Confirm**.

That's it. A yellow banner on every page reminds you that you are in Demo mode. The sample data resets when the app
restarts, or from **Settings → Connection → Reset**.

> [!TIP]
> Step 2 created two files next to `app.py`: `secrets.json.enc` (your settings, encrypted) and `.env` (the key that
> unlocks them). **Back up `.env`.** Without it the settings can't be read.

## Run it with Docker

The Docker image runs as a normal (non-root) user with a read-only file system. It serves the admin app and the
password reset page over HTTPS.

**1. Get the files**

```bash
git clone https://github.com/jonnytech-dev/AnyDirectory.git
cd AnyDirectory
cp docker-compose.example.yml docker-compose.yml
```

**2. Create the encryption key and the first password**

```bash
mkdir -p secrets
docker run --rm python:3.12-slim sh -c "pip -q install cryptography && python -c 'from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())'" > secrets/secrets_key
echo 'choose-a-strong-password' > secrets/owner_password
```

Keep `secrets/secrets_key` safe: it unlocks your saved settings. The Owner password is only used on the first start,
so you can delete that file afterwards.

**3. Start it**

```bash
docker compose up -d --build
```

**4. Open it**

| Page | Address |
|---|---|
| Admin app | `https://your-server/` |
| Password reset page | `https://your-server:8443/` |

Sign in as `owner` with the password from step 2. The first start makes a self-signed certificate, so your browser
shows a warning until you add your own. Run admin commands inside the container like this:

```bash
docker compose exec anydirectory python setup_secrets.py --live    # enter real directory details
docker compose exec anydirectory python reset_2fa.py <username>    # someone lost their authenticator
docker compose exec anydirectory python unlock_account.py <username>
```

Certificates, volumes and upgrades are covered in [docs/docker.md](docs/docker.md).

## Connect your real directories

Going live means AnyDirectory reads your real Google Workspace and makes changes in your real Active Directory.
Most of the work is a one-time setup on the Google and AD side.

| Step | What to do | Guide |
|:-:|---|---|
| 1 | Create a Google service account and a limited AD service account, and turn on LDAPS | [docs/going-live.md](docs/going-live.md) |
| 2 | Put the Google key file in the `keys/` folder | [docs/going-live.md](docs/going-live.md) |
| 3 | Run `python setup_secrets.py --live` and answer the questions | [docs/configuration.md](docs/configuration.md) |
| 4 | In the app, open **Settings → Connection**, press **Run connection check**, then **Go Live** | [docs/going-live.md](docs/going-live.md) |
| 5 | Optional: add Microsoft Entra ID or LDAP from the **Integrations** page | [docs/integrations.md](docs/integrations.md) |

The connection check only reads. If any check fails, the app stays in Demo mode.

> [!WARNING]
> **Read this before going live.** A sync can delete things.
> - If a user, group or empty OU is in AD but not in Google, the sync **deletes** it from AD. Click **Keep** in the
>   preview for anything you want to keep.
> - Group members must match exactly: someone in an AD group but not in the Google group is removed from it.
> - Give the sync **its own OU** (for example `OU=Sync,DC=corp,DC=example,DC=com`) and give the AD service account
>   rights on that OU only. Nothing outside it can then be changed.
> - **Try it on a test OU first.** Always read the preview.

## How it works

```
 Google Workspace  ──read──▶  AnyDirectory  ──preview──▶  you approve  ──write──▶  Active Directory
```

1. **Read** the users, groups and OUs in Google Workspace and in Active Directory.
2. **Compare** them. People are matched by email address.
3. **Preview** what would be created, updated, moved or deleted, and who joins or leaves each group.
4. **Back up and apply.** Your Google data is saved first, and every step is logged.

New AD accounts get a random temporary password. It is emailed to the person or shown to you once, and never saved
in the logs. The app also has a built-in **How It Works** page (the **?** in the top bar).

## Security

- **Two-step sign-in for everyone**, with lockouts after failed attempts and automatic sign-out.
- **Settings are encrypted** on disk. Passwords and keys are typed on the server, never into the web page, and are
  never shown again.
- **The server checks every permission.** Hiding a button is never the only protection.
- **Nothing sensitive is logged.** The activity log never stores passwords, codes or keys.
- **Strict browser protections:** HTTPS in production, a content security policy, and no embedding in other sites.
- **The password reset page runs on its own port** and can't reach the admin app.

Full details and known limits are in [docs/security.md](docs/security.md). To report a problem, see [SECURITY.md](SECURITY.md).

## Documentation

| I want to... | Read |
|---|---|
| Understand the sync step by step | [How it works](docs/how-it-works.md) |
| Run it in Docker | [Docker](docs/docker.md) |
| Connect my real Google Workspace and AD | [Going live](docs/going-live.md) |
| Add Entra ID, LDAP or sync rules | [Integrations](docs/integrations.md) |
| Upgrade from GWS2AD | [Moving from GWS2AD](docs/migration-from-gws2ad.md) |
| Know what a setting or file does | [Configuration](docs/configuration.md) |
| Decide who can do what | [Roles and permissions](docs/roles-and-permissions.md) |
| Let staff reset their own password | [Password reset page](docs/password-reset-portal.md) |
| Run it on a server without Docker | [Deployment](docs/deployment.md) |
| See how it's protected | [Security](docs/security.md) |
| Fix a problem | [Troubleshooting](docs/troubleshooting.md) |
| Run the tests | [Testing](docs/testing.md) |

<details>
<summary><b>Words used in this guide</b></summary>

<br>

- **Integration:** one connection to one directory, for example your Google Workspace domain.
- **Sync rule:** makes one directory follow another. One-way. The default is Google Workspace → Active Directory.
- **User, group:** a person's account, and a set of people such as "Staff".
- **OU (organizational unit):** a folder that holds users.
- **Demo mode / Live mode:** practice with made-up data / work with your real directories.
- **Owner:** the first account. It can do everything.

</details>

<details>
<summary><b>Project layout</b> (for developers)</summary>

<br>

```
app.py                 web app: sign-in, settings, start-up
wsgi.py                entry point for the production server (Docker)
blueprints/            Overview, Directory, Integrations, Activity pages and the /api/v2 API
providers/             Google Workspace, Active Directory, Entra ID, LDAP and the demo data
integrations.py        connections, encrypted secrets and sync rules
sync_engine.py         compare, preview and apply
sync_service.py        sync status and the run lock
directory_service.py   directory changes and the combined lists
activity.py            the audit log and CSV export
auth.py  permissions.py  twofa.py  loginlock.py   sign-in and access rules
reset_portal.py        the self-service password reset page
setup_secrets.py       first-time setup and --live setup
reset_2fa.py  unlock_account.py                  emergency tools, run on the server
Dockerfile  docker/  docker-compose.example.yml  the container image
templates/  static/    the web pages
tests/                 automated tests
docs/                  guides and screenshots
```

</details>

## Tests

```bash
python tests/run_all.py
```

Fourteen suites cover sign-in, two-step verification, lockouts, roles and permissions, Demo and Live mode, the sync,
the password reset page, branding, integrations and the security headers. They run against a throwaway copy of the
app, never a real directory. See [docs/testing.md](docs/testing.md).

## Contributing

Issues and pull requests are welcome. Please run `python tests/run_all.py` first, and never commit real credentials.
The `.gitignore` already leaves out `.env`, `secrets.json.enc`, databases, keys and certificates.

## License

Free to use, not free to modify. You may run AnyDirectory for any purpose at no cost. You may not edit, resell or build
on the code without written permission. Changing settings and the `.env` file is normal use and is allowed.
See [LICENSE](LICENSE).

<p align="center">
  <br>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="static/brand/anydirectory-logo-on-dark.svg">
    <img alt="anydirectory" src="static/brand/anydirectory-logo-on-light.svg" width="220">
  </picture>
  <br>
  <sub>Made by JonnyTech</sub>
</p>
