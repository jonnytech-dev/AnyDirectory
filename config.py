"""
config.py
=========
Loads encrypted secrets and Flask configuration.
Never hardcode secrets in this file.
"""

import os
import json
from pathlib import Path
from cryptography.fernet import Fernet
from dotenv import load_dotenv

# Load .env file if it exists (for local development)
load_dotenv()

# --- Where things live (see paths.py; ANYDIRECTORY_DATA_DIR moves them) ---
import paths
# A .env inside the data directory (Docker volumes) is read too; real
# environment variables always win.
load_dotenv(paths.DATA_DIR / '.env', override=False)
APP_ROOT = paths.APP_ROOT
DATABASE_PATH = paths.DATABASE_FILE
LOGS_PATH = paths.LOGS_DIR
SECRETS_FILE = paths.SECRETS_FILE

# Create the data and logs directories if they don't exist
paths.ensure_dirs()


def load_secrets():
    """
    Loads and decrypts secrets from secrets.json.enc
    Returns a dict of all configuration values.
    """
    if not SECRETS_FILE.exists():
        raise FileNotFoundError(
            f"Secrets file not found: {SECRETS_FILE}\n"
            "Run setup_secrets.py first to create encrypted config."
        )

    # Get encryption key from environment variable or .env file
    encryption_key = os.getenv('SECRETS_KEY')
    if not encryption_key:
        raise ValueError(
            "SECRETS_KEY environment variable not set.\n"
            "Run setup_secrets.py and follow its instructions."
        )

    try:
        # Decrypt the file
        cipher = Fernet(encryption_key.encode())
        with open(SECRETS_FILE, 'rb') as f:
            encrypted = f.read()
        
        decrypted = cipher.decrypt(encrypted)
        secrets = json.loads(decrypted)
        
        return secrets
    except Exception as e:
        raise ValueError(f"Could not decrypt secrets file: {e}")


# Load secrets at startup. The file only needs the app's own settings
# (secret key, first Owner login). Google / Active Directory / email values
# are optional: without them the app runs in Demo mode on sample data.
try:
    SECRETS = load_secrets()
except Exception as e:
    print(f"[ERROR] Failed to load secrets: {e}")
    print("Exiting. Run 'python setup_secrets.py' first (it takes under a minute).")
    exit(1)


def _session_signing_key():
    """
    The key that signs sign-in cookies. setup_secrets.py always stores one. If an
    older settings file has none, one is derived from SECRETS_KEY, which only this
    server knows, so a cookie can never be signed with a key anyone can look up.
    """
    stored = SECRETS.get('flask_secret_key')
    if stored:
        return stored
    import hashlib
    import hmac
    return hmac.new(os.environ['SECRETS_KEY'].encode(), b'anydirectory|session-cookies', hashlib.sha256).hexdigest()


# --- Flask Configuration ---
class Config:
    """Base configuration"""
    SECRET_KEY = _session_signing_key()
    SQLALCHEMY_DATABASE_URI = f'sqlite:///{DATABASE_PATH}'
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    JSON_SORT_KEYS = False
    TEMPLATES_AUTO_RELOAD = False         # pages are read once; a restart picks up a new version
    # The largest request accepted. The biggest real one is a 2 MB logo upload;
    # anything larger is refused before it is read into memory.
    MAX_CONTENT_LENGTH = 4 * 1024 * 1024
    
    # Session configuration
    # 15 minutes of inactivity logs the user out. session.permanent=True
    # is set at login (auth.py), and Flask refreshes this expiry on
    # every request by default (SESSION_REFRESH_EACH_REQUEST), so this
    # is a sliding inactivity timeout, not a fixed time-since-login one -
    # 15 minutes of NO activity logs out; continued use never does.
    PERMANENT_SESSION_LIFETIME = 900  # 15 minutes, in seconds
    # Only send the session cookie over HTTPS when HTTPS is actually
    # enabled - hardcoding this to True would silently break login
    # entirely if USE_HTTPS is off, since the browser would refuse to
    # send a Secure cookie back over plain HTTP.
    SESSION_COOKIE_SECURE = os.environ.get('USE_HTTPS', '').lower() == 'true'
    SESSION_COOKIE_HTTPONLY = True

    # Two-step verification is always required. There is deliberately no
    # setting that turns it off: the only way to clear it for someone is a
    # reset, which makes them set it up again at their next sign-in.
    SESSION_COOKIE_SAMESITE = 'Lax'


# --- Dashboard Admin Account (bootstrap only) ---
# Used ONCE, the very first time the app starts with an empty database,
# to create the first login. Set by setup_secrets.py's admin username/
# password prompt - required. database.py refuses to start with an
# empty database if these aren't set; there's no generated fallback.
ADMIN_CONFIG = {
    'username': SECRETS.get('admin_username'),
    'password': SECRETS.get('admin_password'),
}


# --- Google Workspace Configuration ---
GWS_CONFIG = {
    'key_path': paths.resolve_key_path(SECRETS.get('gws_key_path')),
    'subject': SECRETS.get('gws_subject'),
    'customer': SECRETS.get('gws_customer'),
}


# --- Active Directory Configuration ---
# Demo mode needs a base DN to build sample paths from. It is only a
# placeholder: Live mode refuses to start unless a real one is saved
# (see missing_live_settings below).
DEMO_AD_BASE_DN = 'OU=GWS-Sync,DC=demo,DC=example,DC=com'


def _truthy(value):
    """A saved yes/no setting: True, 'true', 'yes', '1' and 'on' all mean yes"""
    if isinstance(value, bool):
        return value
    return str(value or '').strip().lower() in ('1', 'true', 'yes', 'y', 'on')

AD_CONFIG = {
    'server': SECRETS.get('ad_server'),
    # The root everything lives under: every lookup in ad_connector.py
    # searches the whole subtree beneath this DN, and every new
    # user/group/sub-OU gets created somewhere inside it. Your choice:
    #   - Your actual domain root (e.g. "DC=example,DC=com") - the app
    #     can see and manage objects anywhere in the domain, but the
    #     service account needs domain-wide delegated permissions.
    #   - A dedicated OU you create yourself (e.g.
    #     "OU=GWS-Sync,DC=example,DC=com") - the service account only
    #     ever needs permissions delegated on that one OU (least
    #     privilege), but anything created outside it in AD is invisible
    #     to the sync and won't be matched against GWS.
    # Sub-OUs mirroring GWS's org unit structure, plus the Users and
    # Groups OUs below, all get created directly under this DN.
    'base_dn': SECRETS.get('ad_base_dn') or DEMO_AD_BASE_DN,
    # Where NEW users/groups get created. These are just names, not DNs -
    # they get created as top-level OUs directly under base_dn the first
    # time a user/group is created (auto-created if missing). Not
    # user-configurable during setup on purpose - rename them in Active
    # Directory afterward if you want something different.
    'users_ou_name': 'Users',
    'groups_ou_name': 'Groups',
    'bind_dn': SECRETS.get('ad_bind_dn'),
    'bind_password': SECRETS.get('ad_bind_password'),
    # Check the domain controller's LDAPS certificate (setup_secrets.py --live asks).
    # tls_ca_file: your domain's CA certificate (PEM), for an internal certificate authority.
    'tls_validate': _truthy(SECRETS.get('ad_tls_validate')),
    'tls_ca_file': paths.resolve_key_path(SECRETS.get('ad_tls_ca_file')) if SECRETS.get('ad_tls_ca_file') else None,
}


# --- SMTP Configuration ---
SMTP_CONFIG = {
    'from_address': SECRETS.get('smtp_from_address'),
    'password': SECRETS.get('smtp_password'),
    # Defaults suit a Gmail / Google Workspace sender. Change them in
    # setup (or set smtp_server / smtp_port) for any other mail server.
    'smtp_server': SECRETS.get('smtp_server') or 'smtp.gmail.com',
    'smtp_port': int(SECRETS.get('smtp_port') or 587),
}


# What Live mode needs. Demo mode needs none of it.
LIVE_REQUIRED = {
    'GWS_CONFIG': ['key_path', 'subject', 'customer'],
    'AD_CONFIG': ['server', 'base_dn', 'bind_dn', 'bind_password'],
    'SMTP_CONFIG': ['from_address', 'password'],
}
_LIVE_SECRET_NAMES = {
    ('GWS_CONFIG', 'key_path'): 'gws_key_path', ('GWS_CONFIG', 'subject'): 'gws_subject',
    ('GWS_CONFIG', 'customer'): 'gws_customer', ('AD_CONFIG', 'server'): 'ad_server',
    ('AD_CONFIG', 'base_dn'): 'ad_base_dn', ('AD_CONFIG', 'bind_dn'): 'ad_bind_dn',
    ('AD_CONFIG', 'bind_password'): 'ad_bind_password',
    ('SMTP_CONFIG', 'from_address'): 'smtp_from_address', ('SMTP_CONFIG', 'password'): 'smtp_password',
}


def missing_live_settings():
    """Names of saved settings Live mode still needs (empty list = ready). Reads the
    secrets themselves, so the demo placeholder base DN never counts as set."""
    reload_if_changed()
    return sorted(name for name in _LIVE_SECRET_NAMES.values() if not SECRETS.get(name))


# --- Picking up `setup_secrets.py --live` without a restart ---
# The settings above are read once at start-up. When secrets.json.enc changes on
# disk (someone ran setup_secrets.py while the app was running), the next request
# reads it again and updates these dictionaries in place, so every module that
# imported them sees the new values. GENERATION goes up by one each time, which
# tells the cached Google / AD connectors to sign in again with the new settings.
# A file that cannot be read (half written, wrong key) leaves the old values.
import threading as _threading

GENERATION = 0
_reload_lock = _threading.Lock()


def _mtime():
    try:
        st = SECRETS_FILE.stat()
        return (st.st_mtime_ns, st.st_size)
    except OSError:
        return None


_loaded_mtime = _mtime()
_failed_mtime = None


def _apply(secrets):
    SECRETS.clear()
    SECRETS.update(secrets)
    ADMIN_CONFIG.update(username=SECRETS.get('admin_username'), password=SECRETS.get('admin_password'))
    GWS_CONFIG.update(key_path=paths.resolve_key_path(SECRETS.get('gws_key_path')),
                      subject=SECRETS.get('gws_subject'), customer=SECRETS.get('gws_customer'))
    AD_CONFIG.update(server=SECRETS.get('ad_server'),
                     base_dn=SECRETS.get('ad_base_dn') or DEMO_AD_BASE_DN,
                     bind_dn=SECRETS.get('ad_bind_dn'), bind_password=SECRETS.get('ad_bind_password'),
                     tls_validate=_truthy(SECRETS.get('ad_tls_validate')),
                     tls_ca_file=paths.resolve_key_path(SECRETS.get('ad_tls_ca_file')) if SECRETS.get('ad_tls_ca_file') else None)
    SMTP_CONFIG.update(from_address=SECRETS.get('smtp_from_address'), password=SECRETS.get('smtp_password'),
                       smtp_server=SECRETS.get('smtp_server') or 'smtp.gmail.com',
                       smtp_port=int(SECRETS.get('smtp_port') or 587))


def reload_if_changed():
    """Read secrets.json.enc again if it changed since it was last read. True if it was."""
    global GENERATION, _loaded_mtime, _failed_mtime
    current = _mtime()
    if current is None or current in (_loaded_mtime, _failed_mtime):
        return False
    with _reload_lock:
        if current in (_loaded_mtime, _failed_mtime):
            return False
        try:
            secrets = load_secrets()
            _apply(secrets)
        except Exception as e:
            # Never print the values; the reason is enough. Tried again when the file changes again.
            _failed_mtime = current
            print(f"[WARNING] secrets.json.enc changed but could not be read, keeping the old settings: {type(e).__name__}")
            return False
        _loaded_mtime = current
        GENERATION += 1
    print("[OK] Settings reloaded from secrets.json.enc")
    return True


print("[OK] Configuration loaded")
