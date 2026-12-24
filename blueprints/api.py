"""
blueprints/api.py
=================
JSON API for the Overview, Directory, Integrations and Activity pages
(/api/v2/...). The original /api/... routes in app.py still work.

Every route checks, on the server:
  - that someone is signed in (and, for writes, the CSRF header: app.check_api_csrf),
  - the permission for the action (the same keys as the original API),
  - that the integration / rule exists and the provider supports the action,
  - for AD integrations, that the integration is not a sync destination.
Integration ids and object kinds come from a fixed list; nothing a browser
sends is used as a provider name, an operation name or a file path unchecked.
"""
import threading
import time

from flask import Blueprint, Response, jsonify, request

import activity
import directory_service as ds
import integrations
import mode
import permissions
import sync_service
from auth import get_current_user
from database import SyncRule, db
from providers import Cap, ProviderError, UnsupportedOperation, registry
from web_common import api_permission, json_body, log, stepup_error

bp = Blueprint('api_v2', __name__, url_prefix='/api/v2')

KINDS = ('users', 'groups', 'ous')
SINGULAR = {'users': 'user', 'groups': 'group', 'ous': 'ou'}
PER_PAGE_MAX = 100


def _err(message, status=400, **extra):
    return jsonify({'error': message, **extra}), status


def _row_or_404(integration_id):
    row = integrations.get_row(integration_id)
    return row


# ---------------------------------------------------------------------------
# Short-lived read cache for providers without one of their own (AD, Entra,
# LDAP): the Overview asks for counts and the Directory for rows within
# seconds of each other. Cleared after every write.
# ---------------------------------------------------------------------------
_reads = {}
_reads_lock = threading.Lock()
READ_TTL = 20


def _list(view, kind):
    key = (view.id, kind, mode.get_mode())
    now = time.time()
    with _reads_lock:
        if _reads.get('_generation') != integrations.generation():
            _reads.clear()                           # something was written since: read again
            _reads['_generation'] = integrations.generation()
        hit = _reads.get(key)
        if hit and hit[0] > now:
            return hit[1]
    provider = integrations.provider_for(view)
    items = {'users': provider.list_users, 'groups': provider.list_groups, 'ous': provider.list_ous}[kind]()
    with _reads_lock:
        _reads[key] = (now + READ_TTL, items)
    return items


def clear_reads():
    with _reads_lock:
        _reads.clear()
    integrations.changed()


class _CachedProvider:
    def __init__(self, view):
        self.view = view
        self.p = integrations.provider_for(view)

    def supports(self, cap):
        return self.p.supports(cap)

    def list_users(self):
        return _list(self.view, 'users')

    def list_groups(self):
        return _list(self.view, 'groups')

    def list_ous(self):
        return _list(self.view, 'ous')


def _views(selector):
    """The enabled integrations a request asks for: 'all' or one id"""
    rows = [r for r in integrations.all_rows() if r.enabled]
    if selector in (None, '', 'all'):
        return [integrations.IntegrationView(r) for r in rows], None
    try:
        wanted = int(selector)
    except (TypeError, ValueError):
        return None, _err('Unknown directory.', 404)
    row = integrations.get_row(wanted)
    if not row:
        return None, _err('Unknown directory.', 404)
    if not row.enabled:
        return None, _err(f'{row.name} is disabled. Turn it on in Integrations to browse it.', 409)
    return [integrations.IntegrationView(row)], None


# ---------------------------------------------------------------------------
# Provider types and integrations
# ---------------------------------------------------------------------------
@bp.route('/provider-types', methods=['GET'])
@api_permission('read')
def provider_types():
    return jsonify({'types': [t.public() for t in registry.all_types()]})


@bp.route('/integrations', methods=['GET'])
@api_permission('read')
def list_integrations():
    user = get_current_user()
    return jsonify({
        'integrations': [integrations.public(r) for r in integrations.all_rows()],
        'rules': [integrations.rule_public(r) for r in integrations.all_rules()],
        'demo': mode.is_demo(),
        'can_manage': permissions.can_manage_integrations(user),
        'can_test': permissions.can_test_integrations(user),
    })


@bp.route('/integrations/<int:integration_id>', methods=['GET'])
@api_permission('read')
def get_integration(integration_id):
    row = _row_or_404(integration_id)
    if not row:
        return _err('Unknown integration.', 404)
    user = get_current_user()
    # Settings (never secrets) only for the people who may change them
    data = integrations.public(row, include_config=permissions.can_manage_integrations(user))
    return jsonify({'integration': data, 'type': registry.get(row.provider_type).public()})


def _manage_guard(body):
    """Owner, plus the Owner's current 6-digit code. Returns an error response or None."""
    user = get_current_user()
    if not permissions.can_manage_integrations(user):
        return _err('Only the Owner can change integrations and sync rules.', 403)
    error = stepup_error(user, str(body.get('code', '')))
    if error:
        return _err(error, 403, code_required=True)
    return None


@bp.route('/integrations', methods=['POST'])
@api_permission('read')
def add_integration():
    body = json_body()
    blocked = _manage_guard(body)
    if blocked:
        return blocked
    user = get_current_user()
    provider_type = body.get('provider')
    if not isinstance(provider_type, str) or not registry.get(provider_type):
        return _err('Choose one of the listed providers.')
    config = body.get('config') if isinstance(body.get('config'), dict) else {}
    row, problems = integrations.create(provider_type, body.get('name'), config, user.username)
    if problems:
        log(user.username, 'integration_added', 'failed', {'provider': provider_type, 'problems': problems})
        return _err(' '.join(problems), problems=problems)
    log(user.username, 'integration_added', 'success', {'provider': provider_type, 'name': row.name},
        target=f'integration:{row.id}', integration_id=row.id)
    return jsonify({'success': True, 'integration': integrations.public(row),
                    'message': f'{row.name} was added. Run Test connection to check it.'})


@bp.route('/integrations/<int:integration_id>', methods=['PUT'])
@api_permission('read')
def edit_integration(integration_id):
    body = json_body()
    blocked = _manage_guard(body)
    if blocked:
        return blocked
    user = get_current_user()
    row = _row_or_404(integration_id)
    if not row:
        return _err('Unknown integration.', 404)
    config = body.get('config') if isinstance(body.get('config'), dict) else {}
    problems = integrations.update(row, body.get('name'), config)
    if problems:
        return _err(' '.join(problems), problems=problems)
    clear_reads()
    log(user.username, 'integration_edited', 'success', {'name': row.name, 'fields': sorted(config.keys())},
        target=f'integration:{row.id}', integration_id=row.id)
    return jsonify({'success': True, 'integration': integrations.public(row), 'message': 'Saved.'})


@bp.route('/integrations/<int:integration_id>', methods=['DELETE'])
@api_permission('read')
def remove_integration(integration_id):
    body = json_body()
    blocked = _manage_guard(body)
    if blocked:
        return blocked
    user = get_current_user()
    row = _row_or_404(integration_id)
    if not row:
        return _err('Unknown integration.', 404)
    if row.config_source == 'legacy':
        return _err('This is one of the two default connections. The password reset page and the original '
                    'sync use it, so it cannot be removed. Disable it instead.', 409)
    blockers = integrations.removal_blockers(row)
    if blockers:
        return _err(' '.join(blockers), 409, blockers=blockers)
    name = row.name
    integrations.remove(row)
    clear_reads()
    log(user.username, 'integration_removed', 'success', {'name': name}, target=f'integration:{integration_id}',
        integration_id=integration_id)
    return jsonify({'success': True, 'message': f'{name} was removed. Nothing was changed in the directory itself.'})


@bp.route('/integrations/<int:integration_id>/test', methods=['POST'])
@api_permission('read')
def test_integration(integration_id):
    user = get_current_user()
    if not permissions.can_test_integrations(user):
        return _err('Only the Owner and admins can test connections.', 403)
    row = _row_or_404(integration_id)
    if not row:
        return _err('Unknown integration.', 404)
    result = integrations.test_connection(row)
    log(user.username, 'integration_test', 'success' if result.ok else 'failed',
        {'message': result.message[:200], 'mode': mode.get_mode()}, target=f'integration:{row.id}', integration_id=row.id)
    return jsonify({'ok': result.ok, 'message': result.message, 'steps': result.public_steps(),
                    'integration': integrations.public(row)})


@bp.route('/integrations/<int:integration_id>/state', methods=['POST'])
@api_permission('read')
def set_integration_state(integration_id):
    """
    {enabled: bool} or {sync_enabled: bool}. Turning something OFF is always
    allowed for the Owner without a code (it only stops things); turning it ON
    needs the Owner's code.
    """
    user = get_current_user()
    if not permissions.can_manage_integrations(user):
        return _err('Only the Owner can change integrations.', 403)
    row = _row_or_404(integration_id)
    if not row:
        return _err('Unknown integration.', 404)
    body = json_body()
    field = 'enabled' if 'enabled' in body else 'sync_enabled' if 'sync_enabled' in body else None
    if field is None or not isinstance(body.get(field), bool):
        return _err('Say what to turn on or off.')
    value = body[field]
    if value:
        error = stepup_error(user, str(body.get('code', '')))
        if error:
            return _err(error, 403, code_required=True)
    setattr(row, field, value)
    db.session.commit()
    clear_reads()
    integrations.invalidate_caches()
    log(user.username, 'integration_enabled' if field == 'enabled' else 'integration_sync_toggle', 'success',
        {field: value}, target=f'integration:{row.id}', integration_id=row.id)
    return jsonify({'success': True, 'integration': integrations.public(row)})


# ---------------------------------------------------------------------------
# Sync rules
# ---------------------------------------------------------------------------
@bp.route('/rules', methods=['POST'])
@api_permission('read')
def add_rule():
    body = json_body()
    blocked = _manage_guard(body)
    if blocked:
        return blocked
    user = get_current_user()
    try:
        source_id, destination_id = int(body.get('source_id')), int(body.get('destination_id'))
    except (TypeError, ValueError):
        return _err('Choose a source and a destination.')
    problems = integrations.validate_rule(source_id, destination_id)
    if problems:
        return _err(' '.join(problems), problems=problems)
    src, dst = integrations.get_row(source_id), integrations.get_row(destination_id)
    name = (body.get('name') or f'{src.name} to {dst.name}').strip()[:80] if isinstance(body.get('name', ''), str) else ''
    if not integrations.NAME_PATTERN.match(name):
        return _err('Give the rule a name (1 to 80 letters, numbers and simple punctuation).')
    rule = SyncRule(name=name, source_id=src.id, destination_id=dst.id, created_by=user.username, enabled=False)
    db.session.add(rule)
    db.session.commit()
    log(user.username, 'rule_added', 'success', {'source': src.name, 'destination': dst.name},
        target=f'rule:{rule.id}', rule_id=rule.id, integration_id=dst.id)
    return jsonify({'success': True, 'rule': integrations.rule_public(rule),
                    'message': 'Rule added and turned off. Preview it, then turn it on.'})


@bp.route('/rules/<int:rule_id>', methods=['PUT'])
@api_permission('read')
def edit_rule(rule_id):
    """Rename, or turn on / off. Turning on needs the code; turning off does not."""
    user = get_current_user()
    if not permissions.can_manage_integrations(user):
        return _err('Only the Owner can change sync rules.', 403)
    rule = integrations.get_rule(rule_id)
    if not rule:
        return _err('Unknown sync rule.', 404)
    body = json_body()
    changes = {}
    if 'enabled' in body:
        if not isinstance(body['enabled'], bool):
            return _err('enabled must be true or false.')
        if body['enabled'] and not rule.enabled:
            error = stepup_error(user, str(body.get('code', '')))
            if error:
                return _err(error, 403, code_required=True)
            problems = [p for p in integrations.validate_rule(rule.source_id, rule.destination_id, rule.id)]
            if problems:
                return _err(' '.join(problems))
        rule.enabled = body['enabled']
        changes['enabled'] = body['enabled']
    if 'name' in body:
        name = body['name'].strip() if isinstance(body['name'], str) else ''
        if not integrations.NAME_PATTERN.match(name):
            return _err('Give the rule a name (1 to 80 letters, numbers and simple punctuation).')
        rule.name = name
        changes['name'] = name
    db.session.commit()
    log(user.username, 'rule_edited', 'success', changes, target=f'rule:{rule.id}', rule_id=rule.id,
        integration_id=rule.destination_id)
    return jsonify({'success': True, 'rule': integrations.rule_public(rule)})


@bp.route('/rules/<int:rule_id>', methods=['DELETE'])
@api_permission('read')
def remove_rule(rule_id):
    body = json_body()
    blocked = _manage_guard(body)
    if blocked:
        return blocked
    user = get_current_user()
    rule = integrations.get_rule(rule_id)
    if not rule:
        return _err('Unknown sync rule.', 404)
    if sync_service.is_running(rule.id):
        return _err('This rule is syncing right now. Try again when it finishes.', 409)
    from database import IgnoredSyncItem
    kept = IgnoredSyncItem.query.filter_by(rule_id=rule.id).count()
    if kept and not body.get('confirm_ignored'):
        return _err(f'This rule has {kept} item(s) on its ignore list. They will be forgotten.', 409, ignored=kept,
                    confirm_needed=True)
    IgnoredSyncItem.query.filter_by(rule_id=rule.id).delete()
    name = rule.name
    db.session.delete(rule)
    db.session.commit()
    log(user.username, 'rule_removed', 'success', {'name': name, 'ignored_forgotten': kept}, target=f'rule:{rule_id}',
        rule_id=rule_id)
    return jsonify({'success': True, 'message': f'Rule "{name}" removed. Nothing was changed in either directory.'})


@bp.route('/sync/health', methods=['GET'])
@api_permission('read')
def sync_health():
    rules = [r for r in integrations.all_rules()]
    per_rule = [sync_service.health(r) for r in rules]
    return jsonify({'overall': sync_service.overall(per_rule), 'rules': per_rule})


# ---------------------------------------------------------------------------
# Directory: reading
# ---------------------------------------------------------------------------
@bp.route('/directory/summary', methods=['GET'])
@api_permission('read')
def directory_summary():
    """Users / groups / OUs per enabled integration, and the totals (see 'aggregation')"""
    views, err = _views(request.args.get('integration'))
    if err:
        return err
    per, totals, errors = [], {k: 0 for k in KINDS}, []
    emails = set()
    seen = {k: [] for k in KINDS}           # every record, to count them the way the list merges them
    for view in views:
        entry = {'id': view.id, 'name': view.name, 'provider': view.provider_type}
        provider = integrations.provider_for(view)
        for kind in KINDS:
            if kind == 'ous' and not (provider.supports(Cap.LIST_OUS)):
                entry[kind] = None
                continue
            try:
                items = _list(view, kind)
                entry[kind] = len(items)
                totals[kind] += len(items)
                if kind == 'users':
                    emails.update((u.email or '').lower() for u in items if u.email)
                seen[kind].extend(dict(it.to_dict(), integration_id=view.id) for it in items)
            except Exception as e:
                entry[kind] = None
                errors.append({'id': view.id, 'name': view.name, 'kind': kind, 'error': str(e)[:200]})
        per.append(entry)
    return jsonify({'totals': totals, 'unique_user_emails': len(emails),
                    'unique': {k: len(ds.merge_rows(k, v)) for k, v in seen.items()}, 'integrations': per, 'errors': errors,
                    'aggregation': 'totals add up each directory; unique counts a user, group or OU found in several '
                                   'directories once (matched the way the sync pairs them).'})


@bp.route('/directory/<kind>', methods=['GET'])
@api_permission('read')
def directory_list(kind):
    if kind not in KINDS:
        return _err('Unknown object type.', 404)
    views, err = _views(request.args.get('integration'))
    if err:
        return err
    rows, sources = ds.collect(kind, views, _CachedProvider)
    rows = ds.filter_rows(kind, rows, request.args.get('q', '')[:100], request.args.get('ou', '')[:300],
                          request.args.get('status', '') if request.args.get('status') in ('active', 'disabled', 'suspended') else '')
    sort = request.args.get('sort') if request.args.get('sort') in ('name', 'email', 'directory', 'status') else 'name'
    rows = ds.sort_rows(kind, rows, sort, 'desc' if request.args.get('dir') == 'desc' else 'asc')
    try:
        page = max(1, int(request.args.get('page', 1)))
        per_page = min(PER_PAGE_MAX, max(1, int(request.args.get('per_page', 25))))
    except ValueError:
        page, per_page = 1, 25
    # Strip provider internals the page does not need
    shown = []
    for r in rows:
        r = dict(r)
        ref = r.pop('ref', {}) or {}
        if ref.get('protected'):
            r['protected'] = True
        if 'memberOf' in ref:                    # Google: group emails, for the Edit form
            r['member_of'] = list(ref['memberOf'])
        if 'orgUnitPath' in ref:
            r['org_unit_path'] = ref['orgUnitPath']
        if 'dn' in ref and kind == 'ous':
            r['dn'] = ref['dn']
        shown.append(r)
    # Across directories, one row per user, group or OU (matched the way the sync pairs them)
    shown = ds.merge_rows(kind, shown) if len(views) > 1 else [dict(r, directories=[dict(r)]) for r in shown]
    total = len(shown)
    shown = shown[(page - 1) * per_page: page * per_page]
    return jsonify({'items': shown, 'total': total, 'page': page, 'per_page': per_page,
                    'pages': max(1, -(-total // per_page)), 'sources': sources})


@bp.route('/directory/<int:integration_id>/groups/<path:group_id>/members', methods=['GET'])
@api_permission('read')
def group_members(integration_id, group_id):
    views, err = _views(integration_id)
    if err:
        return err
    provider = integrations.provider_for(views[0])
    try:
        return jsonify({'members': provider.group_members(group_id)})
    except UnsupportedOperation as e:
        return _err(str(e), 409)
    except Exception as e:
        return _err(str(e)[:300], 502)


@bp.route('/directory/<int:integration_id>/capabilities', methods=['GET'])
@api_permission('read')
def directory_capabilities(integration_id):
    row = _row_or_404(integration_id)
    if not row:
        return _err('Unknown directory.', 404)
    view = integrations.IntegrationView(row)
    provider = integrations.provider_for(view)
    return jsonify({'capabilities': sorted(provider.capabilities()), 'write_block': integrations.write_block_reason(view),
                    'follows': integrations.follow_note(view), 'paired': _paired_name(view)})


def _paired_name(view):
    if view.provider_type != 'google_workspace':
        return None
    dest, _rule = integrations.paired_destination(view)
    return dest.name if dest else None


# ---------------------------------------------------------------------------
# Directory: writing
# ---------------------------------------------------------------------------
WRITE_PERMS = {('users', 'POST'): 'create_user', ('users', 'PUT'): 'edit_user', ('users', 'DELETE'): 'delete_user',
               ('groups', 'POST'): 'create_group', ('groups', 'PUT'): 'edit_group', ('groups', 'DELETE'): 'delete_group',
               # OUs in AD: creating and removing structure is an admin-level change
               ('ous', 'POST'): 'edit_group', ('ous', 'DELETE'): 'delete_group'}
WRITE_CAPS = {('users', 'POST'): Cap.CREATE_USER, ('users', 'PUT'): Cap.UPDATE_USER, ('users', 'DELETE'): Cap.DELETE_USER,
              ('groups', 'POST'): Cap.CREATE_GROUP, ('groups', 'PUT'): Cap.UPDATE_GROUP, ('groups', 'DELETE'): Cap.DELETE_GROUP,
              ('ous', 'POST'): Cap.CREATE_OU, ('ous', 'DELETE'): Cap.DELETE_OU}
AUDIT = {('users', 'POST'): 'create_user', ('users', 'PUT'): 'edit_user', ('users', 'DELETE'): 'delete_user',
         ('groups', 'POST'): 'create_group', ('groups', 'PUT'): 'edit_group', ('groups', 'DELETE'): 'delete_group',
         ('ous', 'POST'): 'create_ou', ('ous', 'DELETE'): 'delete_ou'}


def _write(integration_id, kind, object_id=None):
    method = request.method
    key = (kind, method)
    if kind not in KINDS or key not in WRITE_PERMS:
        return _err('Unknown action.', 404)
    user = get_current_user()
    perm = WRITE_PERMS[key]
    if kind == 'ous':
        if not permissions.is_admin_class(user):
            return _err('Only the Owner and admins can add or remove OUs.', 403)
    elif not user.has_permission(perm):
        return _err('You do not have permission to do this.', 403)
    row = _row_or_404(integration_id)
    if not row:
        return _err('Unknown directory.', 404)
    view = integrations.IntegrationView(row)
    provider = integrations.provider_for(view)
    if not provider.supports(WRITE_CAPS[key]):
        return _err(f'{registry.get(row.provider_type).name} ({row.name}) does not support this'
                    + (' in this version.' if registry.get(row.provider_type).status == 'read_only'
                       else ' (read-only demo data).' if mode.is_demo() and row.config_source != 'legacy' else '.'), 409)
    if row.provider_type == 'active_directory':
        block = integrations.write_block_reason(view)
        if block:
            return _err(block, 409)
    elif not row.enabled:
        return _err('This connection is disabled.', 409)

    data = json_body()
    target = f'{SINGULAR[kind]}:{object_id or data.get("email") or data.get("name") or ""}'[:255]
    if method in ('PUT', 'DELETE') and kind in ('users', 'groups') and user.role != permissions.OWNER:
        refusal = protected_refusal(view, provider, kind, object_id, data)
        if refusal:
            text, status = refusal
            log(user.username, AUDIT[key], 'failed', {'refused': REFUSED[status], 'error': text[:300]},
                target=target, integration_id=row.id)
            return _err(text, status)
    try:
        result = _dispatch(view, provider, kind, method, object_id, data)
    except (ProviderError, UnsupportedOperation) as e:
        result = (409, {'error': str(e)}, 'failed', {'error': str(e)[:300]})
    except Exception as e:
        result = (502, {'error': f'The directory could not be reached: {str(e)[:200]}'}, 'failed', {'error': str(e)[:300]})
    status, body, audit_status, details = result
    if status == 200:
        details = _destination_followup(view, provider, kind, method, data, body, details, user.username)
    if audit_status:
        log(user.username, AUDIT[key], audit_status, details, target=target, integration_id=row.id)
    clear_reads()
    return jsonify(body), status


def protected_refusal(view, provider, kind, object_id, data=None):
    """
    (error, status) refusing a change to an administrator account or protected group
    (only the Owner may), or None. Fails closed: if a directory cannot be asked, it
    refuses. Same wording as the older /api routes (directory_service.owner_only_refusal).
    """
    try:
        conn = provider.connector()
        if view.provider_type == 'google_workspace':
            # A user's new password goes to the paired AD account, and the sync carries
            # a group's members, description and removal to the AD group of that name
            dest, _rule = integrations.paired_destination(view)
            ad = integrations.provider_for(dest).connector() if dest else None
            return ds.owner_only_refusal(kind, object_id, gws=conn, ad=ad, cache=provider.cache(), data=data)
        if view.provider_type == 'active_directory':
            return ds.owner_only_refusal(kind, object_id, ad=conn)
        return None
    except Exception as e:
        return (f'Nothing was changed: the directory could not be reached to check whether {object_id} is protected '
                f'({str(e).strip()[:160]}). Try again, or ask the Owner.'), 502


REFUSED = {403: 'protected account or group', 404: 'unknown group', 502: 'could not be checked'}


def _destination_followup(view, provider, kind, method, data, body, details, username):
    """
    A direct change in a connection that a sync rule writes to. A create goes on that
    rule's ignore list (or the sync would delete it for missing from the source); edits
    and deletes say what the next sync may do. Changes body['message']; returns details.
    """
    rules = integrations.incoming_rules(view)
    if not rules:
        return details
    sources = ', '.join(r.source.name for r in rules if r.source) or 'the source'
    note = ''
    if method == 'POST':
        ident = ''
        if kind == 'users':
            ident = data.get('email') if isinstance(data.get('email'), str) else ''
        elif kind == 'groups' and isinstance(data.get('name'), str):
            ident = provider.connector().sanitize_samaccountname(data['name'].strip().replace(' ', ''))
        elif kind == 'ous':
            ident = body.get('dn') or ''
        kept = integrations.keep_direct_create(view, kind, ident, username)
        if kept:
            note = f' It was put on the ignore list of {", ".join(chr(34) + n + chr(34) for n in kept)}, so the sync from {sources} will not delete it.'
            details = dict(details or {}, kept_for_rules=kept)
    elif method == 'DELETE' and kind in ('users', 'groups'):
        note = f' If it still exists in {sources}, the next sync will create it here again.'
    elif method == 'PUT' and kind in ('users', 'groups'):
        note = f' If it also exists in {sources}, the next sync may set names and members back to match it.'
    if note and isinstance(body.get('message'), str):
        body['message'] += note
    return details


def _dispatch(view, provider, kind, method, object_id, data):
    conn = provider.connector()
    if view.provider_type == 'google_workspace':
        cache = provider.cache()
        dest, _rule = integrations.paired_destination(view)
        ad = integrations.provider_for(dest).connector() if dest else None
        if kind == 'users':
            if method == 'POST':
                return ds.gws_create_user(conn, ad, cache, data)
            if method == 'PUT':
                return ds.gws_update_user(conn, ad, cache, object_id, data)
            return ds.gws_delete_user(conn, cache, object_id)
        if kind == 'groups':
            if method == 'POST':
                return ds.gws_create_group(conn, ad, cache, data)
            if method == 'PUT':
                return ds.gws_update_group(conn, cache, object_id, data)
            return ds.gws_delete_group(conn, cache, object_id)
    if view.provider_type == 'active_directory':
        if kind == 'users':
            if method == 'POST':
                return ds.ad_create_user(conn, data)
            if method == 'PUT':
                return ds.ad_update_user(conn, object_id, data)
            return ds.ad_delete_user(conn, object_id)
        if kind == 'groups':
            if method == 'POST':
                return ds.ad_create_group(conn, data)
            if method == 'PUT':
                current = provider.group_members(object_id)
                return ds.ad_update_group(conn, object_id, data, current)
            return ds.ad_delete_group(conn, object_id)
        if kind == 'ous':
            if method == 'POST':
                return ds.ad_create_ou(conn, data.get('parent'), data.get('name'))
            return ds.ad_delete_ou(conn, object_id)
    raise UnsupportedOperation('Not supported.')


@bp.route('/directory/<int:integration_id>/<kind>', methods=['POST'])
@api_permission('read')
def directory_create(integration_id, kind):
    return _write(integration_id, kind)


# ---------------------------------------------------------------------------
# Directory: creating one user or group in several directories at once
# ---------------------------------------------------------------------------
MAX_TARGETS = 50


def create_targets(kind):
    """
    Where a new user or group may be created directly: enabled connections whose
    provider can create it, minus sync destinations (they follow their source).
    Returns (targets, covered): targets are (view, provider) pairs; covered maps
    a destination's id to the Google connection whose create also makes it there.
    """
    cap = WRITE_CAPS[(kind, 'POST')]
    targets, covered = [], {}
    for row in integrations.all_rows():
        view = integrations.IntegrationView(row)
        if not row.enabled:
            continue
        try:
            provider = integrations.provider_for(view)
        except ProviderError:
            continue
        if not provider.supports(cap):
            continue
        if row.provider_type == 'active_directory' and integrations.write_block_reason(view):
            continue
        targets.append((view, provider))
    for view, _provider in targets:
        if view.provider_type == 'google_workspace':
            dest, _rule = integrations.paired_destination(view)
            if dest is not None:
                covered[dest.id] = view
    return targets, covered


def _already_exists(kind, view, provider, data):
    """Name of the directory where this user or group already exists, or None. Raises if it cannot be checked."""
    conns = [(view, provider.connector())]
    if view.provider_type == 'google_workspace':
        dest, _rule = integrations.paired_destination(view)
        if dest is not None:
            conns.append((dest, integrations.provider_for(dest).connector()))
    email = (data.get('email') or '').strip().lower() if isinstance(data.get('email'), str) else ''
    name = (data.get('name') or '').strip() if isinstance(data.get('name'), str) else ''
    for v, conn in conns:
        if kind == 'users':
            found = conn.get_user_security_info(email) if v.provider_type == 'google_workspace' else conn.has_user(email)
        elif v.provider_type == 'google_workspace':
            found = any((g.get('email') or '').lower() == email for g in conn.get_all_groups())
        else:
            sam = conn.sanitize_samaccountname(name.replace(' ', '')).lower()
            found = any((g.get('samAccountName') or '').lower() == sam for g in conn.get_all_groups())
        if found:
            return v.name
    return None


@bp.route('/directory/many/<kind>', methods=['POST'])
@api_permission('read')
def directory_create_many(kind):
    """
    Create one user or group in every chosen directory. The browser sends the
    connection ids; each must be one this person may create in, or nothing is done.
    Everything is checked first (no duplicates anywhere), then each directory is
    written in turn and reported on its own. A directory that fails does not undo
    the ones that already succeeded, and the reply says so.
    """
    if kind not in ('users', 'groups'):
        return _err('Unknown action.', 404)
    user = get_current_user()
    perm = WRITE_PERMS[(kind, 'POST')]
    if not user.has_permission(perm):
        return _err('You do not have permission to do this.', 403)
    data = json_body()
    wanted = data.get('targets')
    if (not isinstance(wanted, list) or not wanted or len(wanted) > MAX_TARGETS
            or not all(isinstance(i, int) and not isinstance(i, bool) for i in wanted)):
        return _err('Choose at least one directory.')
    targets, covered = create_targets(kind)
    by_id = {view.id: (view, provider) for view, provider in targets}
    unknown = [i for i in wanted if i not in by_id]
    if unknown:
        return _err('One of the chosen directories cannot have this added to it. Reload the page and try again.', 409)
    chosen = [by_id[i] for i in dict.fromkeys(wanted)]
    # An AD that a chosen Google copies to gets the account in the same step; never create it twice
    chosen_ids = {v.id for v, _ in chosen}
    chosen = [(v, p) for v, p in chosen if not (v.id in covered and covered[v.id].id in chosen_ids)]
    body = {k: v for k, v in data.items() if k != 'targets'}
    noun = SINGULAR[kind].capitalize()

    # Checks that apply to every directory, before anything is written
    if kind == 'users':
        email = body.get('email') if isinstance(body.get('email'), str) else ''
        pw = body.get('password') if isinstance(body.get('password'), str) else ''
        if not all(isinstance(body.get(k), str) and body.get(k).strip() for k in ('email', 'firstName', 'lastName', 'password')):
            return _err('Missing required fields (email, first name, last name, password)')
        if not isinstance(body.get('confirmPassword'), str) or body['confirmPassword'].strip() != pw.strip():
            return _err('The two passwords do not match. Nothing was created.')
        label = email.strip()
    else:
        if not isinstance(body.get('name'), str) or not body['name'].strip():
            return _err('A group name is required.')
        if any(v.provider_type == 'google_workspace' for v, _ in chosen) and not (isinstance(body.get('email'), str) and body['email'].strip()):
            return _err('Google groups need an email address.')
        g_email = body['email'].strip() if isinstance(body.get('email'), str) else ''
        label = g_email or body['name'].strip()
    if len(chosen) > 1:
        # Org units and groups belong to one Google tenant; with several, use the top level and no groups
        if sum(1 for v, _ in chosen if v.provider_type == 'google_workspace') > 1:
            body['orgUnitPath'] = '/'
            body['groups'] = []
    target = f'{SINGULAR[kind]}:{label}'[:255]
    for view, provider in chosen:
        try:
            where = _already_exists(kind, view, provider, body)
        except Exception as e:
            return _err(f'Not created. {view.name} could not be checked: {str(e)[:200]} Nothing was created.', 502)
        if where:
            return _err(f'Not created. {label} already exists in {where}. Nothing was created anywhere.', 409)

    results = []
    for view, provider in chosen:
        try:
            status, reply, audit_status, details = _dispatch(view, provider, kind, 'POST', None, dict(body))
        except (ProviderError, UnsupportedOperation) as e:
            status, reply, audit_status, details = 409, {'error': str(e)}, 'failed', {'error': str(e)[:300]}
        except Exception as e:
            status, reply, audit_status, details = 502, {'error': f'{view.name} could not be reached: {str(e)[:200]}'}, 'failed', {'error': str(e)[:300]}
        ok = status == 200
        if ok and view.provider_type == 'active_directory':
            details = _destination_followup(view, provider, kind, 'POST', body, reply, details, user.username)
        if audit_status:
            log(user.username, AUDIT[(kind, 'POST')], audit_status, dict(details or {}, bulk=True),
                target=target, integration_id=view.id)
        also = [d.name for d_id, src in covered.items() if src.id == view.id for d in [integrations.get_row(d_id)] if d]
        results.append({'integration_id': view.id, 'name': view.name, 'ok': ok, 'also': also,
                        'kept': bool(ok and (details or {}).get('kept_for_rules')),
                        'message': reply.get('message') if ok else reply.get('error', 'Failed.')})
    clear_reads()

    done = [r for r in results if r['ok']]
    failed = [r for r in results if not r['ok']]
    places = lambda rs: ', '.join(r['name'] + (f' (and {", ".join(r["also"])})' if r['also'] else '') for r in rs)
    kept = [r['name'] for r in done if r['kept']]
    kept_note = (f' In {", ".join(kept)} it was put on the sync ignore list, so the sync will not delete it there.' if kept else '')
    if not failed:
        return jsonify({'success': True, 'results': results, 'message': f'{noun} {label} created in {places(done)}.{kept_note}'})
    why = ' '.join(f'{r["name"]}: {r["message"]}' for r in failed)
    if not done:
        return jsonify({'error': f'Not created anywhere. {why}', 'results': results}), 400
    return jsonify({'success': True, 'partial': True, 'results': results,
                    'message': f'{noun} {label} was created in {places(done)} but NOT in {", ".join(r["name"] for r in failed)}. '
                               f'{why} What was created was not removed; add it to the others separately or delete it.{kept_note}'})


@bp.route('/directory/<int:integration_id>/<kind>/<path:object_id>', methods=['PUT', 'DELETE'])
@api_permission('read')
def directory_change(integration_id, kind, object_id):
    if len(object_id) > 400:
        return _err('That identifier is too long.')
    return _write(integration_id, kind, object_id)


@bp.route('/directory/<int:integration_id>/org-units', methods=['GET'])
@api_permission('read')
def org_units(integration_id):
    """OU choices for the user forms (Google org units, or AD OUs)"""
    views, err = _views(integration_id)
    if err:
        return err
    try:
        ous = _list(views[0], 'ous')
    except Exception as e:
        return _err(str(e)[:300], 502)
    return jsonify({'orgUnits': [{'path': o.path or o.id, 'name': o.name, 'id': o.id} for o in ous
                                 if o.kind == 'ou']})


@bp.route('/directory/export.csv', methods=['GET'])
@api_permission('read')
def directory_export():
    """Users of the chosen directories as CSV (Owner and admins). Audited. Names and emails only."""
    user = get_current_user()
    if not permissions.is_admin_class(user):
        return _err('Only the Owner and admins can export.', 403)
    views, err = _views(request.args.get('integration'))
    if err:
        return err
    rows, _sources = ds.collect('users', views, _CachedProvider)
    rows = ds.filter_rows('users', rows, request.args.get('q', '')[:100])
    import csv
    import io
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(['directory', 'display_name', 'email', 'first_name', 'last_name', 'ou', 'status'])
    for r in ds.sort_rows('users', rows):
        w.writerow([activity._safe_cell(v) for v in (r['integration_name'], r['display_name'], r['email'],
                                                     r['first_name'], r['last_name'], r['ou'], r['status'])])
    log(user.username, 'export_users', 'success', {'rows': len(rows), 'directories': [v.name for v in views]})
    return Response(buf.getvalue(), mimetype='text/csv',
                    headers={'Content-Disposition': 'attachment; filename="anydirectory-users.csv"',
                             'Cache-Control': 'no-store'})


# ---------------------------------------------------------------------------
# Activity
# ---------------------------------------------------------------------------
@bp.route('/activity', methods=['GET'])
@api_permission('view_activity', 'You do not have permission to see the activity log.')
def activity_list():
    data = activity.page(request.args)
    if request.args.get('options'):
        data['options'] = activity.filter_options()
    return jsonify(data)


@bp.route('/activity/<int:entry_id>', methods=['GET'])
@api_permission('view_activity', 'You do not have permission to see the activity log.')
def activity_detail(entry_id):
    entry = activity.detail(entry_id)
    if not entry:
        return _err('Not found.', 404)
    return jsonify(entry)


@bp.route('/activity/export.csv', methods=['GET'])
@api_permission('view_activity', 'You do not have permission to see the activity log.')
def activity_export():
    user = get_current_user()
    body = activity.export_csv(request.args)
    log(user.username, 'export_activity', 'success',
        {k: request.args.get(k) for k in ('category', 'action', 'integration', 'result', 'start', 'end') if request.args.get(k)})
    return Response(body, mimetype='text/csv',
                    headers={'Content-Disposition': 'attachment; filename="anydirectory-activity.csv"',
                             'Cache-Control': 'no-store'})
