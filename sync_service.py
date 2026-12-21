"""
sync_service.py
===============
Health, preview and run of sync rules, shared by the old single-sync routes
(/api/sync-status, /api/sync-preview, /api/sync, which use the default rule)
and the per-rule routes used by the Overview and Integrations pages.

A run is only ever started by a person, after a preview, from an account
with the trigger_sync permission (checked by the route). Only one run per
rule at a time; a second request while one runs is refused, not queued.
"""
import threading
from datetime import datetime

import integrations
from database import SyncStatus

_running = set()
_running_lock = threading.Lock()


def is_running(rule_id):
    with _running_lock:
        return rule_id in _running


def summarize(preview):
    """
    Counts of what a preview would change. Deletions on the ignore list are
    not counted (they are excluded on purpose), and OUs that will be kept
    because they are not empty are not counted either.
    """
    users_del = [u for u in preview.get('users_to_delete', []) if not u.get('ignored')]
    groups_del = [g for g in preview.get('groups_to_delete', []) if not g.get('ignored')]
    ous = preview.get('ous_to_delete', [])
    ous_del = [o for o in ous if o.get('action') == 'delete']
    ignored = (len(preview.get('users_to_delete', [])) - len(users_del)) + \
              (len(preview.get('groups_to_delete', [])) - len(groups_del)) + len([o for o in ous if o.get('ignored')])
    membership = preview.get('group_membership_changes', [])
    # A user whose AD location differs from their Google OU will be moved (it may also be renamed)
    moves = [u for u in preview.get('users_to_update', []) if 'organizationalUnit' in (u.get('changes') or {})]
    create = len(preview.get('users_to_create', [])) + len(preview.get('groups_to_create', [])) + len(preview.get('ous_to_create', []))
    update = len(preview.get('users_to_update', [])) - len(moves) + len(preview.get('groups_to_update', [])) + len(membership)
    delete = len(users_del) + len(groups_del) + len(ous_del)
    return {
        'create': create, 'update': update, 'move': len(moves), 'delete': delete,
        'membership': len(membership), 'ignored': ignored,
        'total': create + update + len(moves) + delete,
        # the older breakdown the dashboard message uses
        '_legacy': {
            'create': create, 'update': len(preview.get('users_to_update', [])) + len(preview.get('groups_to_update', [])),
            'delete': delete, 'membership': len(membership),
        },
    }


def health(rule):
    """
    The state of one rule, checked live (a read-only comparison, nothing changes):
    in_sync | out_of_sync | syncing | failed | unknown | not_runnable
    """
    checked = datetime.utcnow().isoformat() + 'Z'
    base = {'rule_id': rule.id, 'rule_name': rule.name, 'checked_at': checked}
    if is_running(rule.id):
        return {**base, 'state': 'syncing', 'label': 'Syncing', 'message': 'A sync is running now.', 'counts': None}
    ok, reason = integrations.rule_runnable(rule)
    if not ok:
        return {**base, 'state': 'not_runnable', 'label': 'Not available', 'message': reason, 'counts': None}
    try:
        preview = integrations.sync_engine_for(rule).get_sync_preview()
    except Exception as e:
        return {**base, 'state': 'unknown', 'label': 'Unknown', 'message': f'Could not compare: {str(e)[:200]}', 'counts': None}
    if preview.get('error'):
        return {**base, 'state': 'unknown', 'label': 'Unknown', 'message': str(preview['error'])[:300], 'counts': None}
    counts = summarize(preview)
    if rule.last_run_status == 'failed' and counts['total']:
        return {**base, 'state': 'failed', 'label': 'Sync failed', 'counts': counts,
                'message': (rule.last_run_error or 'The last sync failed.')[:300]}
    if counts['total'] == 0:
        msg = f"{counts['ignored']} item(s) on the ignore list are excluded from deletion" if counts['ignored'] else None
        return {**base, 'state': 'in_sync', 'label': 'In sync', 'message': msg, 'counts': counts}
    return {**base, 'state': 'out_of_sync', 'label': 'Out of sync', 'counts': counts,
            'message': f"{counts['total']} pending change(s)"}


def overall(rules_health):
    """One headline state across every rule (the worst one wins)"""
    if not rules_health:
        return {'state': 'no_rules', 'label': 'No sync rules',
                'message': 'Add a sync rule on the Integrations page to keep two directories in step.'}
    order = ['failed', 'syncing', 'out_of_sync', 'unknown', 'not_runnable', 'in_sync']
    worst = min(rules_health, key=lambda h: order.index(h['state']))
    pending = sum((h.get('counts') or {}).get('total', 0) for h in rules_health)
    return {'state': worst['state'], 'label': worst['label'], 'pending': pending,
            'message': worst.get('message'), 'checked_at': worst['checked_at']}


def run(rule):
    """
    Apply one rule (the route has already checked permission and the
    confirmation). Returns (success, differences, engine), or raises RuntimeError('busy').
    """
    with _running_lock:
        if rule.id in _running:
            raise RuntimeError('busy')
        _running.add(rule.id)
    try:
        engine = integrations.sync_engine_for(rule)
        success, differences = engine.sync()
        return success, differences, engine
    finally:
        with _running_lock:
            _running.discard(rule.id)
        integrations.invalidate_caches(provisional=False)


def legacy_status_response(rule):
    """The JSON the original dashboard reads from /api/sync-status, for the default rule"""
    stored = SyncStatus.get_or_create()
    response = stored.to_dict()
    if rule is None:
        response.update(status='error', last_error='There is no sync rule. Add one on the Integrations page.', ignored_count=0)
        response['last_checked_time'] = datetime.utcnow().isoformat()
        return response
    preview = integrations.sync_engine_for(rule).get_sync_preview()
    if preview.get('error'):
        response['status'] = 'error'
        response['last_error'] = preview['error']
        response['ignored_count'] = 0
    else:
        c = summarize(preview)
        legacy = c['_legacy']
        total = legacy['create'] + legacy['update'] + legacy['delete'] + legacy['membership']
        if total == 0:
            response['status'] = 'synced'
            response['last_error'] = (f"{c['ignored']} item(s) on the ignore list are excluded from deletion"
                                      if c['ignored'] else None)
        else:
            response['status'] = 'out_of_sync'
            response['last_error'] = (f"{total} difference(s) found - {legacy['create']} to create, "
                                      f"{legacy['update']} to update, {legacy['delete']} to delete"
                                      + (f", {legacy['membership']} group membership change(s)" if legacy['membership'] else ''))
        response['ignored_count'] = c['ignored']
        response['counts'] = {k: v for k, v in c.items() if k != '_legacy'}
    response['rule_id'] = rule.id
    response['last_checked_time'] = datetime.utcnow().isoformat()
    return response
