"""
paths.py
========
Where AnyDirectory keeps the files that belong to one installation.

By default everything stays next to app.py, exactly where GWS2AD kept it, so an
existing install keeps working with no changes. Set ANYDIRECTORY_DATA_DIR to put
the per-install files somewhere else, for example a Docker volume:

    <data dir>/gw2ad.db               accounts, roles, audit log, integrations
    <data dir>/secrets.json.enc       encrypted settings (key: SECRETS_KEY)
    <data dir>/connection_mode.json   Demo / Live
    <data dir>/branding/              logo and organization name
    <data dir>/logs/                  action and sync log files
    <data dir>/data_backup/           pre-sync snapshots
    <data dir>/keys/                  Google service account key files
    <data dir>/cert.pem, key.pem      HTTPS certificate (ANYDIRECTORY_CERT_DIR overrides)

This module imports nothing from the app, so every other module can use it.
"""
import os
from pathlib import Path

APP_ROOT = Path(__file__).resolve().parent


def env(name, default=None):
    """
    Read a setting, preferring the new ANYDIRECTORY_ name and falling back to
    the old GWS2AD_ name, so existing .env files keep working.
    """
    value = os.environ.get('ANYDIRECTORY_' + name)
    if value is None or value == '':
        value = os.environ.get('GWS2AD_' + name)
    return default if value is None or value == '' else value


def _load_key_file():
    """
    SECRETS_KEY may be given as a file instead (SECRETS_KEY_FILE, e.g. a Docker
    secret at /run/secrets/secrets_key). Read it here, once, so the app and every
    command-line tool (setup_secrets, reset_2fa, unlock_account, backup) find the
    key the same way, including under `docker exec`. A set SECRETS_KEY wins.
    """
    if os.environ.get('SECRETS_KEY'):
        return
    name = os.environ.get('SECRETS_KEY_FILE')
    if not name:
        return
    try:
        value = Path(name).read_text(encoding='utf-8').strip()
    except OSError:
        return                       # the tools then say SECRETS_KEY is missing, as before
    if value:
        os.environ['SECRETS_KEY'] = value


_load_key_file()


def _dir(value, fallback):
    return Path(value).expanduser().resolve() if value else fallback


DATA_DIR = _dir(os.environ.get('ANYDIRECTORY_DATA_DIR'), APP_ROOT)
CERT_DIR = _dir(os.environ.get('ANYDIRECTORY_CERT_DIR'), DATA_DIR)

DATABASE_FILE = DATA_DIR / 'gw2ad.db'          # name kept from GWS2AD so old installs keep their data
SECRETS_FILE = DATA_DIR / 'secrets.json.enc'
MODE_FILE = DATA_DIR / 'connection_mode.json'
BRANDING_DIR = DATA_DIR / 'branding'
LOGS_DIR = DATA_DIR / 'logs'
BACKUP_DIR = DATA_DIR / 'data_backup'
KEYS_DIR = DATA_DIR / 'keys'
CERT_FILE = CERT_DIR / 'cert.pem'
KEY_FILE = CERT_DIR / 'key.pem'


def resolve_key_path(value):
    """
    A Google key path as typed in setup (often 'keys/sa-key.json'). Relative paths
    are looked up in the data directory first, then next to app.py, then as given.
    """
    if not value:
        return value
    p = Path(value).expanduser()
    if p.is_absolute():
        return str(p)
    for base in (DATA_DIR, APP_ROOT):
        candidate = base / p
        if candidate.exists():
            return str(candidate)
    return str(p)


def ensure_dirs():
    """Create the data directory and the folders the app writes to."""
    for d in (DATA_DIR, LOGS_DIR):
        d.mkdir(parents=True, exist_ok=True)
