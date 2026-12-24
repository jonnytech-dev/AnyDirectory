"""
integrations.py
===============
Configured directory connections (integrations) and the sync rules between them.

  - An integration is a row in the `integrations` table plus a provider object
    (providers/) made from it on demand.
  - Non-secret settings are stored as JSON. Secrets (passwords, client secrets)
    are encrypted with a key derived from SECRETS_KEY, the same way two-step
    secrets are (see twofa.py). They are decrypted only inside the server,
    only when a connection is made, and never returned to the browser:
    public() reports only whether each secret is saved.
  - The two integrations created by the upgrade ("legacy") keep reading their
    settings from secrets.json.enc, so an existing GWS2AD install works as before.

Sync rules (version 1): Google Workspace (source of truth) -> Active Directory,
one-way, run by a person after a preview. Rules are checked so they cannot form
a loop or fight: the source and destination must differ, a destination has at
most one rule writing to it, and a destination is never also a source.
"""
import base64
import json
import re
import threading
from datetime import datetime

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

import mode
from database import db, Integration, SyncRule
from providers import Cap, ProviderError, UnsupportedOperation
from providers import registry

NAME_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._&()'/-]{0,79}$")


# ---------------------------------------------------------------------------
# Secret storage
# ---------------------------------------------------------------------------
def _fernet():
    import twofa
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
               info=b'anydirectory/integration/secret/v1').derive(twofa._master_key_bytes())
    return Fernet(base64.urlsafe_b64encode(key))


def encrypt_secrets(values):
    return _fernet().encrypt(json.dumps(values).encode()).decode() if values else None


def decrypt_secrets(blob):
    if not blob:
        return {}
    try:
        return json.loads(_fernet().decrypt(blob.encode()).decode())
    except (InvalidToken, ValueError):
        return {}


# ---------------------------------------------------------------------------
# A plain view of one integration, handed to providers
# ---------------------------------------------------------------------------
class IntegrationView:
    def __init__(self, row):
        self.id = row.id
        self.name = row.name
        self.provider_type = row.provider_type
        self.config_source = row.config_source
        self.enabled = row.enabled
        self.sync_enabled = row.sync_enabled
        self.config = row.config
        self._blob = row.secret_blob
        self.last_test_at = row.last_test_at
        self.last_test_ok = row.last_test_ok
        self.last_test_message = row.last_test_message

    @property
    def secrets(self):
        return decrypt_secrets(self._blob)

    @property
    def ptype(self):
        return registry.get(self.provider_type)


def all_rows():
    return Integration.query.order_by(Integration.id).all()


def get_row(integration_id):
    try:
        return db.session.get(Integration, int(integration_id))
    except (TypeError, ValueError):
        return None


def provider_for(row_or_view):
    view = row_or_view if isinstance(row_or_view, IntegrationView) else IntegrationView(row_or_view)
    ptype = registry.get(view.provider_type)
    if not ptype:
        raise ProviderError(f'Unknown provider type: {view.provider_type}')
    return ptype.cls(view, demo=mode.is_demo())


# ---------------------------------------------------------------------------
# Per-integration Google caches (directory_cache.DirectoryCache)
# ---------------------------------------------------------------------------
_caches = {}
_caches_lock = threading.Lock()


def _cache_key(view):
    # The default integration shares one cache with the old /api/users routes
    return 'legacy-gws' if view.config_source == 'legacy' else f'gws-{view.id}-{mode.get_mode()}'


def gws_cache(provider):
    from directory_cache import DirectoryCache
    key = _cache_key(provider.integration)
    with _caches_lock:
        if key not in _caches:
            _caches[key] = DirectoryCache(provider.connector)
        return _caches[key]


def legacy_gws_cache():
    from directory_cache import DirectoryCache
    from gws_connector import get_gws_connector
    with _caches_lock:
        if 'legacy-gws' not in _caches:
            _caches['legacy-gws'] = DirectoryCache(get_gws_connector)
        return _caches['legacy-gws']


_generation = [0]


def changed():
    """
    Something was written (a directory change, a sync, the ignore list, settings).
    Answers kept for a few seconds (the read cache, the sync health check) are
    not reused after this.
    """
    with _caches_lock:
        _generation[0] += 1


def generation():
    return _generation[0]


def forget(integration_id):
    """
    Drops everything kept in memory for one integration: its Google directory copy
    and its sign-in token. Called when its settings change or it is removed, so the
    old settings are never used again, and a new integration that SQLite gives the
    same id never sees the removed one's directory.
    """
    with _caches_lock:
        for key in [k for k in _caches if k.startswith(f'gws-{integration_id}-')]:
            _caches.pop(key, None)
    try:
        from providers.entra_id import _tokens, _tokens_lock
        with _tokens_lock:
            _tokens.pop(integration_id, None)
    except ImportError:
        pass


def invalidate_caches(provisional=False):
    changed()
    with _caches_lock:
        caches = list(_caches.values())
    for c in caches:
        c.invalidate(provisional=provisional)


# ---------------------------------------------------------------------------
# What the browser may see
# ---------------------------------------------------------------------------
def status_of(view):
    """connected | unreachable | disabled | not_verified | demo"""
    if not view.enabled:
        return 'disabled'
    if mode.is_demo():
        return 'demo'
    if view.last_test_ok is None:
        return 'not_verified'
    return 'connected' if view.last_test_ok else 'unreachable'


STATUS_LABELS = {'connected': 'Connected', 'unreachable': 'Unreachable', 'disabled': 'Disabled',
                 'not_verified': 'Not verified', 'demo': 'Demo data'}


def public(row, include_config=False):
    view = IntegrationView(row)
    ptype = view.ptype
    provider = provider_for(view) if ptype else None
    caps = sorted(provider.capabilities()) if provider else []
    status = status_of(view)
    if status == 'demo' and view.config_source == 'legacy':
        status_label = 'Demo (sample data)'
    else:
        status_label = STATUS_LABELS[status]
    out = {
        'id': view.id, 'name': view.name, 'provider': view.provider_type,
        'provider_name': ptype.name if ptype else view.provider_type,
        'icon': ptype.icon if ptype else 'generic', 'implementation': ptype.status if ptype else 'unknown',
        'implementation_label': ptype.status_label if ptype else 'Unknown',
        'enabled': view.enabled, 'sync_enabled': view.sync_enabled, 'status': status, 'status_label': status_label,
        'last_test_at': view.last_test_at.isoformat() + 'Z' if view.last_test_at else None,
        'last_test_ok': view.last_test_ok, 'last_test_message': view.last_test_message,
        'capabilities': caps, 'capability_labels': [Cap.LABELS.get(c, c) for c in caps],
        'config_source': view.config_source,
        'demo_data': mode.is_demo(),
        'rules': [r.id for r in rules_touching(view.id)],
        'write_block': write_block_reason(view),
        'follows': follow_note(view),
    }
    if provider is not None and view.provider_type == 'active_directory' and not mode.is_demo():
        out['tls_verified'] = provider.tls_verified()
    if include_config and ptype:
        cfg = view.config if view.config_source == 'stored' else legacy_summary(view)
        saved = view.secrets if view.config_source == 'stored' else {}
        out['config'] = {f.name: cfg.get(f.name, f.default) for f in ptype.fields if not f.secret}
        out['secrets_saved'] = {f.name: bool(saved.get(f.name)) for f in ptype.fields if f.secret}
    return out


def legacy_summary(view):
    """Non-secret settings of a default integration, read from secrets.json.enc, for display only"""
    from config import GWS_CONFIG, AD_CONFIG, SECRETS
    if view.provider_type == 'google_workspace':
        return {'key_path': SECRETS.get('gws_key_path') or '', 'subject': GWS_CONFIG.get('subject') or '',
                'customer': GWS_CONFIG.get('customer') or ''}
    if view.provider_type == 'active_directory':
        return {'server': AD_CONFIG.get('server') or '', 'port': 636, 'base_dn': SECRETS.get('ad_base_dn') or '',
                'bind_dn': AD_CONFIG.get('bind_dn') or '', 'tls_validate': bool(AD_CONFIG.get('tls_validate') or AD_CONFIG.get('tls_ca_file')),
                'tls_ca_file': SECRETS.get('ad_tls_ca_file') or ''}
    return {}


# ---------------------------------------------------------------------------
# Creating, changing and removing integrations
# ---------------------------------------------------------------------------
def _clean_form(ptype, form, existing_secrets):
    """(config, secrets, problems) from submitted values. Secrets left empty keep the saved value."""
    config, secrets, problems = {}, dict(existing_secrets or {}), []
    for f in ptype.fields:
        raw = form.get(f.name)
        if f.kind == 'checkbox':
            config[f.name] = raw in (True, 'true', '1', 'on', 1)
            continue
        value = (str(raw) if raw is not None else '').strip()
        if len(value) > f.max_length:
            problems.append(f'{f.label} is too long.')
            continue
        if f.kind == 'number' and value:
            if not value.isdigit() or not (1 <= int(value) <= 65535):
                problems.append(f'{f.label} must be a port number.')
                continue
            value = int(value)
        if f.kind == 'select' and value and value not in [o[0] for o in f.options]:
            problems.append(f'{f.label} has an unknown value.')
            continue
        if f.secret:
            if value:
                secrets[f.name] = value
            elif f.required and not secrets.get(f.name):
                problems.append(f'{f.label} is required.')
            continue
        if not value and f.default not in ('', None):
            value = f.default
        if f.required and value in ('', None):
            problems.append(f'{f.label} is required.')
        config[f.name] = value
    if not problems and ptype.validate:
        problems += ptype.validate(config, secrets)
    return config, secrets, problems


def create(provider_type, name, form, actor):
    ptype = registry.get(provider_type)
    if not ptype:
        return None, ['Choose a provider.']
    name = name.strip() if isinstance(name, str) else ''
    problems = [] if NAME_PATTERN.match(name) else ['Give the connection a name (1 to 80 letters, numbers and simple punctuation).']
    if Integration.query.filter(db.func.lower(Integration.name) == name.lower(),
                                Integration.provider_type == provider_type).first():
        problems.append(f'There is already a {ptype.name} connection with that name.')
    config, secrets, more = _clean_form(ptype, form, {})
    problems += more
    if problems:
        return None, problems
    row = Integration(provider_type=provider_type, name=name, config_source='stored',
                      config_json=json.dumps(config), secret_blob=encrypt_secrets(secrets),
                      enabled=True, sync_enabled=False, created_by=actor)
    db.session.add(row)
    db.session.commit()
    return row, []


def update(row, name, form):
    ptype = registry.get(row.provider_type)
    name = name.strip() if isinstance(name, str) else ''
    problems = [] if NAME_PATTERN.match(name) else ['Give the connection a name (1 to 80 letters, numbers and simple punctuation).']
    clash = Integration.query.filter(db.func.lower(Integration.name) == name.lower(),
                                     Integration.provider_type == row.provider_type, Integration.id != row.id).first()
    if clash:
        problems.append(f'There is already a {ptype.name} connection with that name.')
    if row.config_source == 'legacy':
        # Settings of the default integrations stay in secrets.json.enc (setup_secrets.py --live)
        if problems:
            return problems
        row.name = name
        db.session.commit()
        return []
    config, secrets, more = _clean_form(ptype, form, decrypt_secrets(row.secret_blob))
    problems += more
    if problems:
        return problems
    changed = config != row.config or secrets != decrypt_secrets(row.secret_blob)
    row.name = name
    row.config_json = json.dumps(config)
    row.secret_blob = encrypt_secrets(secrets)
    if changed:
        # New settings have not been tested yet
        row.last_test_ok, row.last_test_at, row.last_test_message = None, None, None
        forget(row.id)
    db.session.commit()
    invalidate_caches()
    return []


def removal_blockers(row):
    rules = rules_touching(row.id)
    if rules:
        return [f'Sync rule "{r.name}" uses this connection. Remove the rule first.' for r in rules]
    return []


def remove(row):
    removed_id = row.id
    db.session.delete(row)
    db.session.commit()
    forget(removed_id)
    invalidate_caches()


def record_test(row, result):
    row.last_test_at = datetime.utcnow()
    row.last_test_ok = bool(result.ok)
    row.last_test_message = (result.message or '')[:300]
    db.session.commit()


def test_connection(row):
    """Read-only connection check. Never raises; records the outcome on the row."""
    try:
        result = provider_for(row).test_connection()
    except Exception as e:      # a broken provider must not break the page
        from providers.base import ConnectionResult
        result = ConnectionResult(False, f'The check could not run: {str(e)[:200]}')
    record_test(row, result)
    return result


# ---------------------------------------------------------------------------
# Sync rules
# ---------------------------------------------------------------------------
def rules_touching(integration_id):
    return SyncRule.query.filter((SyncRule.source_id == integration_id) | (SyncRule.destination_id == integration_id)).all()


def all_rules():
    return SyncRule.query.order_by(SyncRule.id).all()


def get_rule(rule_id):
    try:
        return db.session.get(SyncRule, int(rule_id))
    except (TypeError, ValueError):
        return None


def default_rule():
    rule = SyncRule.query.filter_by(enabled=True).order_by(SyncRule.id).first()
    return rule


def validate_rule(source_id, destination_id, rule_id=None):
    problems = []
    src, dst = get_row(source_id), get_row(destination_id)
    if not src or not dst:
        return ['Choose a source and a destination.']
    if src.id == dst.id:
        problems.append('The source and destination must be different connections.')
    s_prov, d_prov = provider_for(src), provider_for(dst)
    if not s_prov.supports(Cap.SYNC_SOURCE):
        problems.append(f'{src.name} ({registry.get(src.provider_type).name}) cannot be a sync source in this version.')
    if not d_prov.supports(Cap.SYNC_DESTINATION):
        problems.append(f'{dst.name} ({registry.get(dst.provider_type).name}) cannot be a sync destination in this version.')
    others = SyncRule.query.filter(SyncRule.id != (rule_id or -1))
    if others.filter(SyncRule.destination_id == dst.id).first():
        problems.append(f'{dst.name} already has a sync rule writing to it. Two sources would overwrite each other.')
    if others.filter(SyncRule.source_id == dst.id).first() or others.filter(SyncRule.destination_id == src.id).first():
        problems.append('That would create a loop: a connection cannot be both a destination and a source.')
    return problems


def rule_public(rule):
    src, dst = rule.source, rule.destination
    return {
        'id': rule.id, 'name': rule.name, 'enabled': rule.enabled, 'direction': rule.direction,
        'source': {'id': src.id, 'name': src.name, 'provider': src.provider_type,
                   'provider_name': registry.get(src.provider_type).name} if src else None,
        'destination': {'id': dst.id, 'name': dst.name, 'provider': dst.provider_type,
                        'provider_name': registry.get(dst.provider_type).name} if dst else None,
        'objects': rule.objects.split(','), 'schedule': rule.schedule, 'conflict_policy': rule.conflict_policy,
        'last_run_at': rule.last_run_at.isoformat() + 'Z' if rule.last_run_at else None,
        'last_run_status': rule.last_run_status, 'last_run_error': rule.last_run_error,
        'runnable': rule_runnable(rule)[0], 'not_runnable_reason': rule_runnable(rule)[1],
        'kept_count': _kept_count(rule.id),
    }


def _kept_count(rule_id):
    from database import IgnoredSyncItem
    return IgnoredSyncItem.query.filter_by(rule_id=rule_id).count()


def rule_runnable(rule):
    """(ok, reason). A rule runs only when both ends are enabled, take part in sync, and (Live) were verified."""
    if not rule.enabled:
        return False, 'This rule is turned off.'
    for end, label in ((rule.source, 'source'), (rule.destination, 'destination')):
        if not end:
            return False, f'The {label} connection was removed.'
        if not end.enabled:
            return False, f'The {label} connection ({end.name}) is disabled.'
        if not end.sync_enabled:
            return False, f'Sync is turned off for {end.name}.'
        if not mode.is_demo() and end.config_source == 'stored' and not end.last_test_ok:
            return False, f'{end.name} has not passed a connection test yet.'
        if mode.is_demo() and end.config_source == 'stored':
            return False, f'{end.name} is read-only demo data. Only the default connections can sync in Demo mode.'
    return True, ''


def rule_connectors(rule):
    """(source connector, destination connector) for the sync engine"""
    return provider_for(rule.source).connector(), provider_for(rule.destination).connector()


def sync_engine_for(rule):
    from sync_engine import SyncEngine
    gws, ad = rule_connectors(rule)
    return SyncEngine(gws, ad, rule_id=rule.id)


# ---------------------------------------------------------------------------
# Write policy for the Directory page
# ---------------------------------------------------------------------------
def write_block_reason(view):
    """
    Why the Directory page must not write to this integration directly, or None.
    Only a disabled connection is closed. A sync destination can be changed
    directly too (AnyDirectory is the one place to manage every directory);
    see follow_note() and keep_direct_create() for how the sync is told.
    """
    if not view.enabled:
        return 'This connection is disabled.'
    return None


def incoming_rules(view):
    """Enabled sync rules that copy another connection into this one."""
    return SyncRule.query.filter_by(destination_id=view.id, enabled=True).order_by(SyncRule.id).all()


def follow_note(view):
    """What a direct change here means for the sync that writes to it, or None if nothing writes to it."""
    rules = incoming_rules(view)
    if not rules:
        return None
    sources = ', '.join(r.source.name for r in rules if r.source) or 'another connection'
    return (f'{view.name} also receives changes from {sources} through a sync rule. Anything you add only here is put on '
            f'that rule\'s ignore list, so the sync leaves it alone. Edits to items that also exist in {sources} may be set '
            f'back at the next sync, and deleting one that still exists there brings it back.')


KEEP_TYPES = {'users': 'user', 'groups': 'group', 'ous': 'ou'}


def keep_direct_create(view, kind, identifier, added_by):
    """
    After creating something directly in a sync destination: put it on the ignore list
    of every rule writing to it, so the next sync does not delete it for being missing
    from the source. Returns the names of the rules it was kept for.
    """
    from database import IgnoredSyncItem
    if kind not in KEEP_TYPES or not identifier:
        return []
    ident = identifier.strip().lower() if kind == 'ous' else identifier.strip()
    names = []
    for rule in incoming_rules(view):
        IgnoredSyncItem.add_ignored_item(KEEP_TYPES[kind], ident, reason=f'Created directly in {view.name}',
                                         added_by=added_by, rule_id=rule.id)
        names.append(rule.name)
    return names


def sync_destinations(source_view):
    """
    Every enabled connection an enabled rule copies this one to. A delete or a
    membership change here reaches each of them at its next sync, so a check on what
    may be changed must ask all of them. (A sync runs only when the rule and both
    connections are on, and only the Owner can turn one back on.)
    """
    if source_view is None:
        return []
    rules = SyncRule.query.filter_by(source_id=source_view.id, enabled=True).order_by(SyncRule.id).all()
    return [IntegrationView(r.destination) for r in rules if r.destination and r.destination.enabled]


def legacy_google_view():
    """The Google connection the older /api routes write to (the settings from setup_secrets.py), or None"""
    row = (Integration.query.filter_by(provider_type='google_workspace', config_source='legacy')
           .order_by(Integration.id).first())
    return IntegrationView(row) if row else None


def paired_destination(gws_view):
    """The AD integration an enabled rule copies this Google integration to (for all-or-nothing creates)."""
    rule = SyncRule.query.filter_by(source_id=gws_view.id, enabled=True).order_by(SyncRule.id).first()
    if not rule or not rule.destination or not rule.destination.enabled:
        return None, None
    return IntegrationView(rule.destination), rule


__all__ = ['IntegrationView', 'provider_for', 'public', 'create', 'update', 'remove', 'test_connection',
           'all_rules', 'get_rule', 'default_rule', 'validate_rule', 'rule_public', 'rule_runnable',
           'sync_engine_for', 'write_block_reason', 'follow_note', 'keep_direct_create', 'paired_destination',
           'sync_destinations', 'legacy_google_view', 'UnsupportedOperation']
