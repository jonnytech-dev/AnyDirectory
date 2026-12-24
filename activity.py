"""
activity.py
===========
Reading the audit log for the Activity page: categories, filters, paging,
one entry's detail, and CSV export.

What leaves the server is cleaned again here, on top of the redaction done
when an entry is written (database.AuditLog.redact): anything under a key
that sounds secret is dropped, and the export never includes the raw sync
log lines or the source IP address column beyond what the page already shows.
"""
import csv
import io
import json
from datetime import datetime, timedelta

from database import AuditLog, Integration, SyncRule, db

CATEGORIES = {
    'sync': ('Sync', lambda a: a in ('trigger_sync', 'sync_preview', 'add_ignored_item', 'remove_ignored_item',
                                     'edit_ignored_note', 'toggle_email_settings') or a.startswith('rule_')),
    'directory': ('Directory', lambda a: a in ('create_user', 'edit_user', 'delete_user', 'create_group', 'edit_group',
                                              'delete_group', 'create_ou', 'delete_ou', 'export_users')),
    'auth': ('Sign-in and security', lambda a: a.startswith(('login', '2fa', 'reset_', 'account_')) or a in (
        'logout', 'password_change', 'username_changed', 'email_changed', 'profile_change')),
    'integration': ('Integrations', lambda a: a.startswith('integration_') or a in ('connection_test', 'mode_live', 'mode_demo', 'demo_reset')),
}

LABELS = {
    'trigger_sync': 'Sync applied', 'sync_preview': 'Sync previewed', 'add_ignored_item': 'Kept in destination',
    'remove_ignored_item': 'Removed from keep list', 'edit_ignored_note': 'Keep note changed',
    'toggle_email_settings': 'New-user email setting changed',
    'create_user': 'User created', 'edit_user': 'User changed', 'delete_user': 'User deleted',
    'create_group': 'Group created', 'edit_group': 'Group changed', 'delete_group': 'Group deleted',
    'create_ou': 'OU created', 'delete_ou': 'OU deleted', 'export_users': 'Users exported',
    'login': 'Signed in', 'login_password': 'Password step', 'login_2fa': 'Two-step code', 'logout': 'Signed out',
    '2fa_enrolled': 'Two-step set up', '2fa_reset': 'Two-step reset', '2fa_stepup': 'Code check',
    '2fa_recovery_used': 'Recovery code used', '2fa_recovery_regenerated': 'Recovery codes replaced',
    '2fa_device_changed': 'Authenticator changed', 'password_change': 'Own password changed',
    'account_created': 'Account created', 'account_edited': 'Account changed', 'account_deleted': 'Account deleted',
    'account_password_reset': 'Account password reset', 'account_unlocked': 'Account unlocked',
    'account_reactivated': 'Account turned on or off', 'account_2fa_reset': 'Account two-step reset',
    'reset_code_requested': 'Reset code requested', 'reset_code_wrong': 'Wrong reset code',
    'reset_code_verified': 'Reset code accepted', 'reset_password_changed': 'Password reset (self-service)',
    'reset_rate_limited': 'Reset request throttled',
    'integration_added': 'Integration added', 'integration_edited': 'Integration changed',
    'integration_removed': 'Integration removed', 'integration_test': 'Connection tested',
    'integration_enabled': 'Integration turned on or off', 'integration_sync_toggle': 'Sync participation changed',
    'rule_added': 'Sync rule added', 'rule_edited': 'Sync rule changed', 'rule_removed': 'Sync rule removed',
    'connection_test': 'Connection tested', 'mode_live': 'Switched to Live', 'mode_demo': 'Switched to Demo',
    'demo_reset': 'Demo data reset', 'save_branding': 'Branding saved', 'remove_logo': 'Logo removed',
    'role_created': 'Role created', 'role_edited': 'Role changed', 'role_deleted': 'Role deleted',
    'export_activity': 'Activity exported',
}

RESULTS = {'success': 'Success', 'failed': 'Failed', 'partial': 'Partial'}
_DROP_WORDS = ('password', 'secret', 'token', 'code_value', 'otp', 'credential', 'private', 'logs')
PER_PAGE_MAX = 100


def category_of(action):
    for key, (_, test) in CATEGORIES.items():
        if test(action or ''):
            return key
    return 'settings'


def _clean(value):
    if isinstance(value, dict):
        return {k: _clean(v) for k, v in value.items()
                if not (any(w in str(k).lower() for w in _DROP_WORDS) and not isinstance(v, (bool, int, float, type(None))))}
    if isinstance(value, list):
        return [_clean(v) for v in value[:50]]
    if isinstance(value, str):
        return value[:500]
    return value


def _names():
    integrations = {i.id: i.name for i in Integration.query.all()}
    rules = {r.id: r.name for r in SyncRule.query.all()}
    return integrations, rules


def _row(entry, names, with_details=False):
    integrations, rules = names
    try:
        details = json.loads(entry.details) if entry.details else None
    except ValueError:
        details = None
    out = {
        'id': entry.id, 'timestamp': entry.timestamp.isoformat() + 'Z', 'action': entry.action,
        'event': LABELS.get(entry.action, entry.action.replace('_', ' ').capitalize()),
        'category': category_of(entry.action), 'actor': entry.admin_username, 'target': entry.target,
        'result': entry.status, 'result_label': RESULTS.get(entry.status, entry.status),
        'integration_id': entry.integration_id, 'integration': integrations.get(entry.integration_id),
        'rule_id': entry.rule_id, 'rule': rules.get(entry.rule_id),
    }
    if with_details:
        out['details'] = _clean(details)
        out['source'] = entry.source
    return out


def _parse_date(value, end=False):
    try:
        d = datetime.strptime(value, '%Y-%m-%d')
    except (TypeError, ValueError):
        return None
    return d + timedelta(days=1) if end else d


def query(args):
    """Filtered, newest first. args: category, action, integration, result, start, end, q, page, per_page"""
    q = AuditLog.query
    category = args.get('category') or 'all'
    if category in CATEGORIES:
        actions = [a for a, in db.session.query(AuditLog.action).distinct() if category_of(a) == category]
        q = q.filter(AuditLog.action.in_(actions or ['-']))
    elif category == 'settings':
        actions = [a for a, in db.session.query(AuditLog.action).distinct() if category_of(a) == 'settings']
        q = q.filter(AuditLog.action.in_(actions or ['-']))
    action = (args.get('action') or '').strip()
    if action:
        q = q.filter(AuditLog.action == action[:50])
    integration = args.get('integration')
    if integration not in (None, '', 'all'):
        try:
            q = q.filter(AuditLog.integration_id == int(integration))
        except ValueError:
            pass
    result = args.get('result')
    if result in RESULTS:
        q = q.filter(AuditLog.status == result)
    start, end = _parse_date(args.get('start')), _parse_date(args.get('end'), end=True)
    if start:
        q = q.filter(AuditLog.timestamp >= start)
    if end:
        q = q.filter(AuditLog.timestamp < end)
    text = (args.get('q') or '').strip()[:100]
    if text:
        like = f"%{text.replace('%', '').replace('_', '')}%"
        q = q.filter(db.or_(AuditLog.admin_username.ilike(like), AuditLog.target.ilike(like), AuditLog.action.ilike(like)))
    return q.order_by(AuditLog.timestamp.desc(), AuditLog.id.desc())


def page(args):
    try:
        number = min(1_000_000, max(1, int(args.get('page', 1))))      # a huge number is not a server error
        per_page = min(PER_PAGE_MAX, max(1, int(args.get('per_page', 25))))
    except (TypeError, ValueError, OverflowError):
        number, per_page = 1, 25
    q = query(args)
    total = q.count()
    names = _names()
    items = [_row(e, names) for e in q.offset((number - 1) * per_page).limit(per_page).all()]
    return {'items': items, 'total': total, 'page': number, 'per_page': per_page,
            'pages': max(1, -(-total // per_page))}


def detail(entry_id):
    entry = db.session.get(AuditLog, entry_id)
    return _row(entry, _names(), with_details=True) if entry else None


def filter_options():
    actions = sorted({a for a, in db.session.query(AuditLog.action).distinct()})
    return {
        'categories': [{'key': k, 'label': v[0]} for k, v in CATEGORIES.items()] + [{'key': 'settings', 'label': 'Settings'}],
        'actions': [{'key': a, 'label': LABELS.get(a, a.replace('_', ' ').capitalize())} for a in actions],
        'results': [{'key': k, 'label': v} for k, v in RESULTS.items()],
        'integrations': [{'id': i.id, 'name': i.name, 'provider': i.provider_type} for i in Integration.query.order_by(Integration.id).all()],
    }


def export_csv(args, limit=10000):
    """CSV of the filtered entries. No details column: only who, what, when, where and the result."""
    names = _names()
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(['timestamp_utc', 'event', 'action', 'category', 'actor', 'target', 'integration', 'sync_rule', 'result'])
    for e in query(args).limit(limit).all():
        r = _row(e, names)
        w.writerow([_safe_cell(v) for v in (r['timestamp'], r['event'], r['action'], r['category'], r['actor'],
                                           r['target'], r['integration'] or '', r['rule'] or '', r['result'])])
    return buf.getvalue()


def _safe_cell(value):
    """Stops a spreadsheet from running a cell as a formula (CSV injection)"""
    text = '' if value is None else str(value)
    return "'" + text if text[:1] in ('=', '+', '-', '@', '\t', '\r') else text
