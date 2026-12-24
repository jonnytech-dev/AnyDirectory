# Security model

AnyDirectory holds the keys to your Google Workspace and can create, change and delete accounts in Active Directory, so the web app in
front of it is the sensitive part. This page says what is protected, how, and what is **not**.

## What is protected, and how

### Signing in

- **Two-step verification is mandatory, for everyone, with no off switch.** A password alone never gets anyone in: until an account has paired an authenticator app it can use nothing,
  and the only way to clear it for someone is a reset that makes them set it up again at their next sign-in.
- **Standard TOTP** (RFC 6238): 6 digits, 30-second steps, one step of clock drift allowed. Works with any authenticator app.
- **Each code works once.** Replaying one, even within its 30 seconds, is refused.
- **Lockouts.** Five wrong passwords, or five wrong codes, lock the account for 15 minutes. The lock is stored in the database and survives restarts.
  A wrong username gets the same message as a wrong password, and unknown names are tracked in memory (capped) so a locked-out unknown name behaves like a real one. People cannot discover which usernames exist.
- **Recovery codes.** Ten, shown once at setup, each usable once. Stored only as keyed hashes (HMAC-SHA-256), never in a form that can be read back.
- **Authenticator secrets are encrypted at rest** with a key derived (HKDF) from the app's secret key.
- **Passwords** are hashed (PBKDF2-SHA-256 through Werkzeug), 12 to 128 characters, cannot contain the username, are refused when they are a common word padded with numbers or symbols (`Password1234!`) or a simple run (`abcdefghijkl`), and a new one must differ from the old. The check is offline: a password is never sent anywhere.
- **Sessions** end after 15 minutes of inactivity and after 12 hours at most. The cookie is `HttpOnly`, `SameSite=Lax`, and `Secure` when HTTPS is on.
  A new password, a two-step reset, a new authenticator app, deactivation and reactivation sign that account out everywhere else, so a copied cookie stops working.
  A session also belongs to one account only: an account made later with a deleted one's number is never signed in by it.
- **Guessing in parallel doesn't help.** Password, code and reset-code checks run one at a time per account, so many requests sent at once are all counted, and a code is used only once.
- **The sign-in form carries a token** like every other form, and the sign-out link carries one too, so another site cannot sign someone in or out.

### Doing things

- **Sensitive actions re-ask for your own current code:** account and role changes, unlocks, resets, deletes, and the Demo / Live switch. A stolen browser session cannot quietly do them.
- **The server enforces permissions on every request.** Hidden buttons are a convenience; calling the API directly without the permission is refused. The tests exercise every route for every kind of account.
- **CSRF tokens** protect every form, and every JSON API write must send the page's token in the `X-CSRF-Token` header; the session cookie is also `SameSite=Lax`.
- **Browser security headers** on every admin page and API answer: a Content-Security-Policy (scripts only from the app, inline scripts only with a per-request nonce, no framing, no plugins), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: same-origin`, a `Permissions-Policy` that turns off camera, microphone and location, and HSTS over HTTPS. The password reset page sends a stricter set of its own.
- **One Owner**, enforced by a unique database index. Nobody can touch the Owner's account, and nobody can grant a permission they do not hold.
- **Username and email changes need the current password.** Names that appear in the audit history cannot be reused.
- **No page or API answer is cached** (`Cache-Control: no-store`), so directory data, QR codes, recovery codes and temporary passwords never stay in a browser or proxy cache. Style sheets, scripts and the logo keep normal caching.
- **Requests over 4 MB are refused** before they are read (the largest real one is a 2 MB logo), and audit entries are cut to their column sizes, so a huge typed username cannot fill the disk.
- **Directory administrator accounts** (Google super and delegated admins, AD accounts and groups AD protects) can be changed or deleted from the dashboard only by the Owner, and the self-service reset page refuses them. An alias or user ID is checked as the account it names, and a Google group as the AD group it syncs to (a rename too), in every AD the Google connection syncs to. If AD cannot be searched (a wrong base DN, no right to read), the change is refused, never treated as "not an admin". The sync never deletes a protected AD account and never changes or deletes a protected AD group, so a Google group can't become a way into Domain Admins and an administrator's AD account can't be removed through Google. See [roles-and-permissions.md](roles-and-permissions.md).
- **Audit log** of sign-ins, failures, account and role changes, syncs, mode switches and resets, both in the database and in log files. Secrets and temporary passwords are never written to either.

### Secrets

- Credentials live in `secrets.json.enc` (Fernet), with the key in `.env`, kept apart.
- **Demo mode needs none.** The Google, AD and mail values are only entered with `setup_secrets.py --live` on the server, never typed into the web interface.
- A temporary password for a new user is shown once, or emailed, and not stored.
- Nothing in this repository is a real credential. `.gitignore` excludes the secrets file, `.env`, databases, keys and certificates.

### Reaching Google and AD

- **Google:** a service account with domain-wide delegation, limited to the user and group scopes plus **read-only** OUs. Revocable on its own.
- **AD:** a dedicated, unprivileged service account, delegated on one OU (recommended). **LDAPS only**: passwords are never set over unencrypted LDAP.
- **Certificates are checked** for email (STARTTLS) always, for added AD and LDAP connections by default, and for the
  default AD connection once `setup_secrets.py --live` has turned it on (with your domain's CA certificate if it has
  its own). The connection check and the Integrations page say plainly while it is off.
- **Sync deletes things.** AD users, groups and (empty) OUs under the base DN that are not in Google are removed unless on the ignore list. A dedicated base-DN OU limits the blast radius;
  the preview and a pre-sync backup of Google data are the safety net. Review the preview every time.

### Demo mode cannot change anything real

Demo connectors hold data in memory and never open a network connection; email is never sent. The mode defaults to Demo, and a missing or damaged
mode file means Demo. Switching to Live is Owner-only, needs the Owner's code, and requires every connection check to pass.

## Known limitations

Honest list. Some are fine for a small internal tool and some you may want to fix before wider use.

1. **The audit log shows the connecting address.** Behind a reverse proxy that is the proxy's address, unless you set `ANYDIRECTORY_TRUST_PROXY=true`, which then believes the last `X-Forwarded-For` entry. Set it only when your proxy is the only way in.
2. **No per-IP rate limiting.** Lockout is per account, so someone who knows a username can lock that person out for 15 minutes, repeatedly. It stops guessing, and it can be abused to annoy. Each failed sign-in also adds an audit entry and a small log file, which are never pruned automatically. Put the app on a network only admins can reach.
3. **Email is a contact detail only** for admin accounts. The separate [password reset page](password-reset-portal.md) lets Google users reset their own AD and Google passwords with a code sent to their work email, so whoever can open that mailbox can reset both passwords. Google and Active Directory administrators are excluded. The page is HTTPS only and does not start without a certificate.
4. **The Content-Security-Policy allows inline `style=""` attributes** (`style-src 'unsafe-inline'`). Scripts are strict: only files from `/static` and inline scripts carrying the page's one-time nonce run.
5. **HSTS is sent only over HTTPS**, for one year, without `includeSubDomains`, so other names on your domain are not affected. Browsers apply it to every port of the app's own host name, so another service on that same name (a NAS's own web page, for example) must be reached over HTTPS too.
6. **`python app.py` uses Flask's built-in server.** That is adequate for a handful of admins on an internal network, and it is what the Windows install uses. The Docker image runs gunicorn instead (`wsgi.py`, `docker/gunicorn.conf.py`); on Linux without Docker you can run the same command.
7. **Single instance only.** The directory cache and the unknown-name tracking live in process memory, and SQLite is the database. Do not run several copies against one database.
8. **The first Owner password you typed during setup stays (encrypted) in `secrets.json.enc`.** It is only read on the very first start. Changing your password in the app does not change that stored copy, so never reuse the setup password anywhere else.
9. **Anyone with write access to the app folder on the server** can flip the mode file, read the database, or run the emergency tools. Protect the folder with NTFS permissions ([deployment.md](deployment.md)).
10. **Tested with stand-ins, not your directory.** See the README's note on trying Live on a test OU first.

## Reporting a problem

See [SECURITY.md](../SECURITY.md).
