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
    <td align="center" width="25%"><h3>17</h3>automated test suites<br><sub>run them yourself in one command</sub></td>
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
      <b>Apply sync</b>, and deletes need you to type how many. Administrator accounts are never touched.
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
3. You read it and press **Apply sync**. Active Directory now matches Google.

## Features

| | |
|---|---|
| **Overview** | Your organization's name and logo at the top. On the left: every connected directory with a status dot, whether AD is in sync, totals, recent sync activity and pending changes. On the right: a preview of your users, groups and OUs. |
| **Directory** | Pick a directory on the left (or **All directories**), browse its users, groups and OUs on the right. Each person, group and OU is listed once, with a logo for every directory it is in. Search, filter, export to CSV, and add, edit or delete where the directory allows it. Add a user or group to **all directories** at once, or to one. Set passwords and change group members. |
| **Sync with preview** | One-way sync from Google Workspace to Active Directory. Read the preview, keep anything you don't want removed, then apply. AD administrator accounts and groups are listed as **Left alone** and never changed or deleted. |
| **Integrations** | One slim row per connection (status, sync switch, **Test** and **Settings**), so a long list stays readable. On the left: Demo / Live mode, the connection check, sync status and sync rules. The connection check also checks what the AD service account is allowed to do. |
| **Activity** | A searchable log of sign-ins, connection tests, changes, syncs and password events, with a CSV export. Passwords, codes and keys are never recorded. |
| **Roles** | One Owner, Admins, and your own roles (such as "Help Desk") that can only do what you allow. The server checks every action, not just the buttons. Only the Owner can change Google or AD administrator accounts, and a refused change says exactly why. |
| **Two-step sign-in** | Everyone uses an authenticator app. Lockouts, recovery codes and automatic sign-out are built in. |
| **Settings** | Its own side panel next to the main navigation: your profile, accounts, roles, the ignore list and branding. |
| **Password reset page** | A separate page where staff reset their own password with a code sent to their work email. It sets the new password in Google and AD at once. |
| **Branding** | Add your organization's name and logo. The logo replaces the AnyDirectory logo: in the side navigation, on the sign-in pages, as the browser tab icon, and on the password reset page. The name is shown large on the sign-in, two-step and reset pages, and above the Overview. |
| **Docker** | A small, locked-down image with a health check. No secrets are stored inside it. |

### Supported directories

| Directory | Read | Make changes | Sync |
|---|:-:|:-:|:-:|
| Google Workspace | ✅ | ✅ | Source |
| Active Directory (over secure LDAPS) | ✅ | ✅ | Destination |
| Microsoft Entra ID | ✅ | — | — |
| LDAP (over LDAPS or StartTLS) | ✅ | — | — |

You can add, edit and delete users, groups and OUs in Google Workspace and Active Directory straight from the
**Directory** page, or in one go with **All directories**. The sync then keeps AD matching Google
(passwords set in AnyDirectory go to both). Entra ID and LDAP are **view only** in this version. A directory that isn't set up shows as **Not connected**.
The app never pretends a connection works.

## Screenshots

All screenshots use Demo mode's made-up organization (`example.com`). None of it is a real person or network.

<table>
<tr>
<td width="50%" valign="top"><img src="docs/screenshots/anydirectory/overview.png" alt="Overview: connected directories, totals and pending changes on the left, a preview of the users on the right"><br><sub><b>Overview.</b> Directories, totals and pending changes at a glance.</sub></td>
<td width="50%" valign="top"><img src="docs/screenshots/anydirectory/directory.png" alt="Directory: every user listed once, with a logo for each directory they are in"><br><sub><b>Directory.</b> Each person once, with a logo for every directory they are in.</sub></td>
</tr>
<tr>
<td width="50%" valign="top"><img src="docs/screenshots/anydirectory/sync-preview.png" alt="The sync preview with counts, deletes first, Keep buttons and a Left alone section for a protected AD group"><br><sub><b>Sync preview.</b> Every change before it happens. Protected AD groups and accounts are left alone.</sub></td>
<td width="50%" valign="top"><img src="docs/screenshots/anydirectory/integrations.png" alt="Integrations: connection mode, sync status and sync rules on the left, one row per connection on the right"><br><sub><b>Integrations.</b> Demo or Live, one row per connection, and sync rules.</sub></td>
</tr>
<tr>
<td width="50%" valign="top"><img src="docs/screenshots/anydirectory/protected.png" alt="An Admin's edit of a Google super admin is refused with the message: Nothing was changed, the account is a Google Workspace super admin, only the Owner can change or delete administrator accounts"><br><sub><b>Administrators are protected.</b> Only the Owner can change them, and the message says why.</sub></td>
<td width="50%" valign="top"><img src="docs/screenshots/anydirectory/activity-detail.png" alt="Activity: the audit log with the details of the refused change"><br><sub><b>Activity.</b> Every sign-in, test, change and sync, with filters, details and a CSV export.</sub></td>
</tr>
<tr>
<td width="50%" valign="top"><img src="docs/screenshots/anydirectory/settings-roles.png" alt="Settings side panel with the Roles page: Owner, Admin and Custom"><br><sub><b>Settings.</b> Profile, accounts, roles, the ignore list and branding.</sub></td>
<td width="50%" valign="top"><img src="docs/screenshots/anydirectory/sign-in.png" alt="The sign-in page with the organization's name"><br><sub><b>Sign in</b> with your organization's name, then two-step verification for everyone.</sub></td>
</tr>
<tr>
<td colspan="2" valign="top"><img src="docs/screenshots/anydirectory/password-reset.png" alt="The four steps of the self-service password reset page: email, code, new password, done"><br><sub><b>Password reset page.</b> Email, code, new password, done. One new password for Google and AD.</sub></td>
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

You land on the **Overview**, full of sample people. Click **Preview sync**, read the preview, and press **Apply sync**.
The sample sync deletes a few things, so you are asked to type `delete` and the number to confirm.

That's it. A yellow banner on every page reminds you that you are in Demo mode. The sample data resets when the app
restarts, or from **Integrations → Connection mode → Reset**.

> [!TIP]
> Step 2 created two files next to `app.py`: `secrets.json.enc` (your settings, encrypted) and `.env` (the key that
> unlocks them). **Back up `.env`.** Without it the settings can't be read.

## Run it with Docker

The Docker image runs as a normal (non-root) user with a read-only file system. It serves the admin app and the
password reset page over HTTPS.

> [!IMPORTANT]
> **Inside the container, everything lives in `/data`.** The settings file, the database, the logo and the Google
> key file are all in that one folder (a Docker volume). Two things follow from this:
> - Run the admin tools **inside** the container with `docker compose exec anydirectory python ...`.
>   A plain `python setup_secrets.py` on the server saves to the cloned folder, which the container never reads.
> - Paths you type into AnyDirectory are paths **inside the container**, such as `keys/my-key.json`.
>   A path on your server, such as `/opt/stacks/...`, does not exist inside the container.

**1. Get the files**

```bash
git clone https://github.com/jonnytech-dev/AnyDirectory.git
cd AnyDirectory
cp docker-compose.example.yml docker-compose.yml
```

Open `docker-compose.yml` and change `ANYDIRECTORY_HOSTNAME` to your server's name. Ports `443` (admin app) and
`8443` (password reset page) must be free; change the left-hand numbers under `ports:` if they are not.

**2. Create the encryption key and the first password**

```bash
mkdir -p secrets
docker run --rm python:3.12-slim sh -c "pip -q install cryptography && python -c 'from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())'" > secrets/secrets_key
printf '%s' 'choose-a-strong-password' > secrets/owner_password
```

Keep a copy of `secrets/secrets_key` somewhere safe, away from the server. It unlocks your saved settings and two-step
sign-in pairings: without it they cannot be read. The Owner password must be at least 12 characters and is only used on
the first start. After you have signed in, empty the file with `: > secrets/owner_password`. Don't delete it, because
Compose still expects it and the next start would fail.

> Moving from GWS2AD? Do not make a new key. Put the `SECRETS_KEY` from your old `.env` in `secrets/secrets_key`,
> do not create `owner_password`, and follow [Moving an existing install](#moving-an-existing-install-into-docker).

**3. Start it**

```bash
docker compose up -d --build
docker compose ps          # shows "healthy" after about 30 seconds
```

**4. Open it**

| Page | Address |
|---|---|
| Admin app | `https://your-server/` |
| Password reset page | `https://your-server:8443/` |

Sign in as `owner` with the password from step 2 and set up two-step sign-in. The first start makes a self-signed
certificate, so your browser shows a warning until you add your own. The app starts in **Demo mode** with sample data.

Admin commands always run inside the container:

```bash
docker compose exec anydirectory python setup_secrets.py --live    # enter or change real directory details
docker compose exec anydirectory python reset_2fa.py <username>    # someone lost their authenticator
docker compose exec anydirectory python unlock_account.py <username>
```

**Update to a new version**

```bash
cd /path/to/anydirectory          # the folder with docker-compose.yml
git pull
docker compose up -d --build
```

Your settings, accounts, logo and history are in the `/data` volume, so they are kept. Press **Ctrl+F5** in the browser
afterwards so it loads the new pages. Use `sudo docker compose` if your server needs it. About once a month, also get
the base system's security fixes with `docker compose build --pull && docker compose up -d`.

After this version's update everyone signs in once more, because sessions now end when a password or authenticator
changes. If your own `docker-compose.yml` was copied from an older example, compare it with
`docker-compose.example.yml`. The example now adds a grace period for a running sync, a small `/tmp` in memory, a
memory limit and a small log size. These lines go under the `anydirectory:` service, indented like `image:`:

```yaml
    stop_grace_period: 60s
    tmpfs:
      - /tmp:size=64m,mode=1777,noexec,nosuid
    mem_limit: 1g
    logging:
      driver: json-file
      options:
        max-size: "10m"
        max-file: "3"
```

**Behind a reverse proxy?** If a reverse proxy (for example the one built into your NAS) is the **only** way to reach
the app, add these under `environment:`, so the activity log and the reset page's limits use each person's real address
instead of the proxy's:

```yaml
      ANYDIRECTORY_TRUST_PROXY: "true"    # admin app: the address in the activity log
      RESET_TRUST_PROXY: "true"           # reset page: its limits per computer
```

Leave them out if people can reach the container's ports directly, because then anyone could fake their address.
To make sure only the proxy can reach the app, start the port lines with `127.0.0.1:` (for example
`"127.0.0.1:443:4443"`). Keep HTTPS between the proxy and the container.

Certificates, volumes, backups and upgrades are covered in [docs/docker.md](docs/docker.md).

## Connect your real directories

Going live means AnyDirectory reads your real Google Workspace and makes changes in your real Active Directory.
Most of the work is a one-time setup on the Google and AD side ([docs/going-live.md](docs/going-live.md)): a Google
service account with domain-wide delegation, a limited AD service account, and LDAPS turned on.

> [!NOTE]
> In **Demo mode every integration shows sample data**, including ones you add with your own settings. Nothing real is
> used until the Owner presses **Go Live**.

### Step 1: Put the Google key file in the container

The key file is the `.json` file you downloaded for the Google service account. Copy it into `/data/keys/` inside
the container and give it to the app's user (uid `10001`):

```bash
docker volume ls | grep anydirectory-data        # the volume name, e.g. anydirectory_anydirectory-data

docker run --rm -v anydirectory_anydirectory-data:/data -v /path/to/folder/with/the/key:/src alpine \
  sh -c "mkdir -p /data/keys && cp /src/your-key-file.json /data/keys/ && chown -R 10001:10001 /data/keys && chmod 600 /data/keys/*.json"
```

Check that the container can see it, and note the **exact** file name:

```bash
docker compose exec anydirectory ls -l /data/keys/
# -rw------- 1 anydirectory anydirectory 2410 ... workspace-ad-sync-123456-abcdef.json
```

The owner must show as `anydirectory`. If your `docker-compose.yml` maps a server folder to `/data` instead of using
a volume, put the file in that folder's `keys/` and run `sudo chown 10001:10001` and `sudo chmod 600` on it.

### Step 2: Save your settings

```bash
docker compose exec anydirectory python setup_secrets.py --live
```

It asks for the Google, Active Directory and email details and stores them encrypted in `/data/secrets.json.enc`.
Answer **yes** to *Check the domain controller's certificate?* If your domain has its own certificate authority, copy
its certificate (Base-64 PEM) into `/data/keys/` the same way as the Google key and give `keys/<file name>` as the
*CA certificate file* ([details](docs/going-live.md#34-ldaps-port-636)).
For the key path, type a **relative** path with the exact file name from step 1:

```
keys/workspace-ad-sync-123456-abcdef.json
```

Run it again any time to change a value; pressing Enter keeps the saved one. **No restart is needed**: the app reads
the new settings on the next page load. Passwords and keys are never typed into the web page.

### Step 3: Check, then go live

1. Sign in as the **Owner** and open **Integrations**. The **Connection mode** panel on the left says how many settings
   are still missing; click that line to see which.
2. Press **Run connection check**. It signs in to Google, AD and email and reads one item each, and checks what the AD
   service account is allowed to do (create users, groups and OUs, reset passwords, **Unexpire Password**), and whether
   the domain controller's certificate is checked. It changes nothing. A missing right is listed by name, with what to grant.
3. Press **Go Live** and enter your 6-digit code. Live only turns on if every check passes; otherwise the app stays in
   Demo and says what failed. Live needs the Google, Active Directory **and** email settings.
4. Optional: add Microsoft Entra ID, LDAP or more domains with **Add integration**
   ([docs/integrations.md](docs/integrations.md)). Press **Test** on its row; an added connection must
   pass it before it can sync.

### Moving an existing install into Docker

To keep the settings, accounts and history of a GWS2AD or AnyDirectory install that ran without Docker:

1. **Back up** the old folder: `gw2ad.db`, `secrets.json.enc`, `.env`, `connection_mode.json`, `keys/`, `branding/`,
   `cert.pem`, `key.pem`.
2. Put the `SECRETS_KEY` value from the old `.env` in `secrets/secrets_key`. The key must be the one the old
   `secrets.json.enc` was made with. Do not create `secrets/owner_password`, and remove the `ANYDIRECTORY_OWNER_*`
   lines and the `owner_password` secret from `docker-compose.yml`: the accounts already exist.
3. Create the volumes without starting the app, then copy the old files in:

   ```bash
   docker compose build && docker compose create
   docker run --rm -v anydirectory_anydirectory-data:/data -v /path/to/old/install:/old alpine \
     sh -c "cd /old && cp -a gw2ad.db secrets.json.enc connection_mode.json keys branding /data/ ; chown -R 10001:10001 /data"
   docker run --rm -v anydirectory_anydirectory-certs:/certs -v /path/to/old/install:/old alpine \
     sh -c "cp /old/cert.pem /old/key.pem /certs/ ; chown -R 10001:10001 /certs"
   ```

4. `docker compose up -d`. On the first start the database is upgraded (a backup is made first, `gw2ad.db.pre-v2.bak`).
5. If the old key path was a full path (such as `C:\GWS2AD\keys\sa-key.json`), change it to `keys/<file name>` with
   `setup_secrets.py --live` as in step 2.

To copy only the settings file into a running container, back up the current one first with
`docker compose exec anydirectory cp /data/secrets.json.enc /data/secrets.json.enc.bak`, then copy it in the same way.

### If something does not work

| What you see | What it means and what to do |
|---|---|
| Integrations still show sample data | The app is in Demo mode. Press **Go Live** in the Connection mode panel |
| My settings are not picked up | They were saved outside the container. Run `docker compose exec anydirectory python setup_secrets.py --live` |
| Key file not found / `No such file` | The path is a server path or the name is wrong. Run `docker compose exec anydirectory ls -l /data/keys/` and use `keys/<exact name>` |
| `cp: can't stat '/src/...'` when copying | The file is not in the folder you mounted. Find it with `sudo find / -name "part-of-the-name*" 2>/dev/null` and mount that folder, or upload it again |
| Permission denied on the key file | Run the copy command again (it sets the owner to `10001`), or `sudo chown 10001:10001` the file |
| Log says `secrets.json.enc changed but could not be read` | The file was made with a different key. The app keeps the old settings. Use the key from the `.env` it came with |
| `unauthorized_client` | Domain-wide delegation is missing, has the wrong Client ID, or a scope is missing |
| `invalid_grant` | The admin email the service account acts as is not a super admin, or is suspended |
| Creating a user fails at `Password never expires` / `insufficientAccessRights` | The AD service account needs **Unexpire Password** on the domain object itself, not the OU: `dsacls "DC=corp,DC=example,DC=com" /G "CORP\svc_account:CA;Unexpire Password"` on a domain controller. The connection check lists it |
| `socket sending error EOF` after the app sat idle | Fixed: the domain controller closed an idle connection and the app now reconnects by itself. Update to the latest version |
| Integrations still show the old layout after an update | Press Ctrl+F5 to load the new page scripts and styles |
| `certificate verify failed` | Certificate checking is on and the domain controller's certificate is not trusted. Give your domain's CA certificate as the *CA certificate file* in `setup_secrets.py --live`, and use the DC's full host name |
| "Only the Owner can change or delete administrator accounts" | The message says why: a Google or AD administrator, or a group that syncs to an AD administrator group. Only the Owner can change it |
| "Left alone: protected in ..." in the sync preview | Those AD accounts or groups are administrators. The sync never deletes or changes them; do it in AD itself |

More in [docs/troubleshooting.md](docs/troubleshooting.md).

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

New AD accounts get a random password, marked **Password never expires** (nobody is asked to change it at next sign-in). It is
emailed to the person or shown to you once, and never saved in the logs. The app also has a built-in **How It Works** page (the **?** at the bottom of the side navigation).

## Security

- **Two-step sign-in for everyone**, with lockouts after failed attempts and automatic sign-out (15 minutes idle,
  12 hours at most). A new password or authenticator signs that account out everywhere else, and guesses sent in
  parallel are all counted.
- **Settings are encrypted** on disk. Passwords and keys are typed on the server, never into the web page, and are
  never shown again.
- **The server checks every permission.** Hiding a button is never the only protection. A test reads every route
  in the app and checks that each one needs a sign-in, a form token and the right permission.
- **Directory administrators are protected.** Google super and delegated admins and AD admin accounts and groups can
  be changed or deleted only by the Owner, and the self-service reset page refuses them. The error says exactly why.
  If a directory can't be asked, nothing changes. The sync never deletes an AD administrator account and never touches a
  protected AD group, so a Google group named like Domain Admins can't put anyone in it.
- **Certificates are checked** on email and on the AD connection, so a fake server cannot collect passwords. Older
  installs: run `setup_secrets.py --live` once and answer **yes** to *Check the domain controller's certificate?*
- **Nothing sensitive is logged.** The activity log never stores passwords, codes or keys.
- **Strict browser protections:** HTTPS in production, a content security policy, no embedding in other sites, no
  caching of directory data, and requests over 4 MB refused.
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

Seventeen suites cover sign-in, two-step verification, lockouts, roles and permissions, Demo and Live mode, the sync,
the password reset page, branding, integrations, the AD connection and permission check, and the security headers.
`test_security_sweep.py` reads every route from the app and checks that each one needs a sign-in, a form token and the
right permission, so a new route cannot quietly skip a protection. They run against a throwaway copy of the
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
