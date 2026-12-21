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
        return _err(f'This rule has {kept} item(s) on its keep list. They will be forgotten.', 409, ignored=kept,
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
    unique = {'users': set(), 'groups': set()}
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
                if kind in unique:          # same email in two directories = one person / group
                    unique[kind].update((it.email or '').strip().lower() or f'{view.id}:{it.id}' for it in items)
            except Exception as e:
                entry[kind] = None
                errors.append({'id': view.id, 'name': view.name, 'kind': kind, 'error': str(e)[:200]})
        per.append(entry)
    return jsonify({'totals': totals, 'unique_user_emails': len(emails),
                    'unique': {k: len(v) for k, v in unique.items()}, 'integrations': per, 'errors': errors,
                    'aggregation': 'totals add up each directory; unique counts someone in several directories (same email) once.'})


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
    # Across directories, one row per person or group (matched by email)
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
                    'paired': _paired_name(view)})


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
    try:
        result = _dispatch(view, provider, kind, method, object_id, data)
    except (ProviderError, UnsupportedOperation) as e:
        result = (409, {'error': str(e)}, 'failed', {'error': str(e)[:300]})
    except Exception as e:
        result = (502, {'error': f'The directory could not be reached: {str(e)[:200]}'}, 'failed', {'error': str(e)[:300]})
    status, body, audit_status, details = result
    if audit_status:
        log(user.username, AUDIT[key], audit_status, details, target=target, integration_id=row.id)
    clear_reads()
    return jsonify(body), status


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
