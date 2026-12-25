# Running AnyDirectory in Docker

The image is small and plain: `python:3.12-slim`, the app, its Python packages, and
nothing else. It runs as an unprivileged user (uid 10001), works with a read-only root
filesystem and no Linux capabilities, and has a health check.

**Nothing secret is in the image.** `.dockerignore` keeps out `.env`, `secrets.json.enc`,
databases, keys, certificates, logs, logos and backups. They live in two volumes:

| Volume | Holds |
|---|---|
| `/data` | `gw2ad.db`, `secrets.json.enc`, `connection_mode.json`, `logs/`, `data_backup/`, `branding/`, `keys/` |
| `/certs` | `cert.pem`, `key.pem` |

The `SECRETS_KEY` that decrypts the settings is given when the container starts (as a
variable, or better as a file with `SECRETS_KEY_FILE`). Keep it somewhere safe and
separate from the volumes: without it the settings cannot be read, and with it and a copy
of `/data` anyone can read them.

## Quick start with Compose

```bash
cp docker-compose.example.yml docker-compose.yml
mkdir -p secrets
# 1. the encryption key (once; keep a copy somewhere safe)
docker run --rm python:3.12-slim sh -c "pip -q install cryptography && \
  python -c 'from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())'" > secrets/secrets_key
# 2. the first Owner password (12+ characters, the app's own rules)
printf '%s' 'choose a long password' > secrets/owner_password
docker compose up -d --build
docker compose ps          # STATUS shows "healthy" after about 30 seconds
# 3. once you have signed in, empty the password file (do not delete it: Compose still
#    mounts it, and a missing file stops the next start)
: > secrets/owner_password
```

To update: `git pull && docker compose up -d --build`. About once a month, also get the
base system's security fixes: `docker compose build --pull && docker compose up -d`.
Don't update while a sync is running. The example compose file gives a running sync
60 seconds to finish (`stop_grace_period`).

Open `https://<host>/` for the admin app and `https://<host>:8443/` for the password reset
page. Sign in as `owner` (or the `ANYDIRECTORY_OWNER_USERNAME` you set); two-step
verification is set up on the first sign-in. The app starts in **Demo mode** with sample
data.

`secrets/` and `docker-compose.yml` are in `.gitignore`.

## What the container does when it starts

1. Reads `SECRETS_KEY` (or `SECRETS_KEY_FILE`) and refuses to start without it.
2. **First start only:** if `/data/secrets.json.enc` does not exist, creates it with the
   Owner from `ANYDIRECTORY_OWNER_USERNAME` and `ANYDIRECTORY_OWNER_PASSWORD` (or
   `_PASSWORD_FILE`). Those variables are not used again and are removed from the app's
   environment.
3. If `/certs` has no `cert.pem` / `key.pem`, makes a self-signed certificate for
   `ANYDIRECTORY_HOSTNAME` (comma-separated names allowed). Set
   `ANYDIRECTORY_SELF_SIGNED=false` to refuse to start without your own certificate.
4. Upgrades the database if needed (a backup is made first), then starts **gunicorn**, a
   production web server, serving the admin app on port 4443 and the reset page on port
   8443, both HTTPS (TLS 1.2 or newer). It is one process with several threads
   (`ANYDIRECTORY_THREADS`, default 8), because the app keeps its cache and sync guard in
   memory. Which site answers is decided by the port the connection arrived on, never by
   the `Host` header, so the reset port cannot reach admin pages. See `wsgi.py` and
   `docker/gunicorn.conf.py`.

## Running the admin tools

The tools read the key from `SECRETS_KEY_FILE` themselves, so they work with `exec`:

```bash
docker compose exec anydirectory python setup_secrets.py --live      # Live settings (interactive)
docker compose exec anydirectory python reset_2fa.py --list
docker compose exec anydirectory python reset_2fa.py <username>      # someone lost their phone
docker compose exec anydirectory python unlock_account.py <username>
```

## Ports

| Container port | Service | Compose maps it to |
|---|---|---|
| 4443 | Admin app (HTTPS) | 443 |
| 8443 | Password reset page (HTTPS only, no admin pages) | 8443 |

The reset page is a separate service on its own port, so you can publish it to staff while
keeping the admin port reachable only from an admin network or VPN. To turn it off, set
`RESET_PORTAL=false`.

## Using your own certificate

Put `cert.pem` (with any intermediate certificates after it) and `key.pem` in the
`/certs` volume and restart. For example:

```bash
# the files must belong to the app's user (uid 10001), or HTTPS cannot read the key
docker run --rm -v <project>_anydirectory-certs:/certs -v "$PWD":/src alpine \
  sh -c "cp /src/cert.pem /src/key.pem /certs/ && chown 10001:10001 /certs/*.pem && chmod 600 /certs/key.pem"
docker compose restart
```

(`docker compose cp` would leave them owned by root, and the app could not read `key.pem`.)

The self-signed certificate is made once. To make it again for new names, for example
after changing `ANYDIRECTORY_HOSTNAME`, delete `cert.pem` and `key.pem` from the volume and
restart. `ANYDIRECTORY_HOSTNAME` takes host names, one-word local names (`nas`) and IP
addresses, comma separated.

## Going Live

Live mode needs the Google, AD and mail settings. Run the same setup as on a server,
inside the container:

```bash
# 1. the Google key file into /data/keys, owned by the app's user (uid 10001)
docker run --rm -v <project>_anydirectory-data:/data -v /folder/with/the/key:/src alpine \
  sh -c "mkdir -p /data/keys && cp /src/<key file>.json /data/keys/ && chown -R 10001:10001 /data/keys && chmod 600 /data/keys/*.json"
docker compose exec anydirectory ls -l /data/keys/          # the exact name, owned by anydirectory
# 2. the settings; for the key path type keys/<exact file name>, not a path on the server
docker compose exec anydirectory python setup_secrets.py --live
```

Run `setup_secrets.py` inside the container as shown. Run on the server itself, it would save to the cloned folder,
which the container does not read. Paths you enter are paths inside the container.

Then switch to Live in the **Connection mode** panel at the top of **Integrations** (Owner only). No restart is needed after `setup_secrets.py`: the app reads the changed settings on the next page load. See
[going-live.md](going-live.md). The AD connection is LDAPS; if your domain uses its own
certificate authority, copy its certificate (PEM) into `/data/keys/` and give `keys/<file name>` as the *CA certificate
file* when `setup_secrets.py --live` asks, so the domain controller's certificate is checked
([going-live.md](going-live.md#34-ldaps-port-636)).

## Moving an existing install into Docker

Copy `gw2ad.db`, `secrets.json.enc`, `connection_mode.json`, `keys/` and `branding/` (and
`logs/`, `data_backup/` if you want them) into the data volume, and `cert.pem`, `key.pem`
into the certificate volume, owned by uid 10001. Use the `SECRETS_KEY` from the old
`.env`. Do not set the Owner variables: the settings already exist. See
[migration-from-gws2ad.md](migration-from-gws2ad.md).

## Backups

Back up the `/data` volume (it is a few megabytes) and keep the `SECRETS_KEY` separately.
For example:

```bash
# the volume is named <compose project>_anydirectory-data; see: docker volume ls
docker run --rm -v <project>_anydirectory-data:/data -v "$PWD":/backup alpine \
  tar czf /backup/anydirectory-data.tgz -C /data .
```

## Notes and limits

- The container serves HTTPS itself with gunicorn. It is meant for an internal tool with a
  handful of administrators. Run one container per database. If you put a reverse proxy
  in front, keep HTTPS between the proxy and the container. The sign-in lockout counts
  wrong passwords per account, so a proxy doesn't change it. The audit log shows the
  proxy's address unless you set `ANYDIRECTORY_TRUST_PROXY=true`, and the reset page counts its
  per-computer limits against the proxy (so everyone shares them) unless you set
  `RESET_TRUST_PROXY=true`. Only set them when a proxy of your own is the only way in, because
  otherwise anyone could fake their address.
  A buffering proxy in front of the reset page (8443) also protects the app from slow,
  deliberately stalled connections.
- Keep `USE_HTTPS=true` (the image's default). The container always serves HTTPS, and the
  setting also marks the sign-in cookie as HTTPS-only.
- The health check calls `https://127.0.0.1:4443/healthz` inside the container. That
  endpoint answers only `{"status": "ok"}` and needs no sign-in.
- The image was built and tested here on Docker 29: first start in Demo mode, the
  self-signed certificate, the health check, both HTTPS ports, plain HTTP refused on the
  reset port, the reset port having no admin routes, and data kept across restarts.
