"""
test_anydirectory_flow.py

What AnyDirectory added on top of GWS2AD, checked through the real app in a
throwaway copy (Demo mode, no network):

  * the version-2 database upgrade (integrations, the default sync rule, a backup)
  * every API write needs the page's CSRF token
  * only the Owner, with a fresh 6-digit code, adds or changes integrations and rules
  * secrets are stored encrypted and never come back from the API
  * a sync destination is read-only in Directory; read-only providers refuse writes
  * sync rules cannot loop or share a destination
  * the Activity log: permission, categories, details without secrets, CSV export
    that a spreadsheet cannot run as formulas
  * the Entra ID and LDAP providers against recorded answers and an in-memory server

Run it:
    python tests/test_anydirectory_flow.py
"""
import csv
import glob
import io
import json
import os

import test_support as T

env = T.build()
H = T.Helpers(env)

import integrations                                         # copied into the throwaway project by build()
import mode
from database import Integration, SyncRule, SchemaMeta, AuditLog, db
from providers import registry
from providers import entra_id, ldap_directory
from providers.base import Cap, ProviderError

ENTRA_SECRET = 'S3cr3t~value-that-must-never-come-back'
TENANT = '11111111-2222-3333-4444-555555555555'
CLIENT = 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee'


def api(method, path, body=None, **kw):
    r = H.api(method, path, body, **kw)
    return r.status_code, (r.get_json(silent=True) or {})


def owner_code():
    return H.fresh_code('admin')


def in_app(fn):
    with env.flask_app.app_context():
        db.session.expire_all()
        return fn()


# ------------------------------------------------------------------ steps
def setup_accounts():
    for name in ('admin', 'boss2', 'helper', 'viewer'):
        H.enroll(name)
    H.sign_in('admin')
    assert mode.is_demo(), 'these checks run in Demo mode'


def the_database_upgrade_made_the_defaults_and_a_backup():
    def check():
        rows = {i.id: i for i in Integration.query.all()}
        assert rows[1].provider_type == 'google_workspace' and rows[1].config_source == 'legacy'
        assert rows[2].provider_type == 'active_directory' and rows[2].config_source == 'legacy'
        rule = db.session.get(SyncRule, 1)
        assert rule and rule.source_id == 1 and rule.destination_id == 2 and rule.direction == 'one_way'
        cols = {r[1] for r in db.session.execute(db.text('PRAGMA table_info(audit_logs)'))}
        assert {'integration_id', 'rule_id'} <= cols
        cols = {r[1] for r in db.session.execute(db.text('PRAGMA table_info(ignored_sync_items)'))}
        assert 'rule_id' in cols
        version = db.session.get(SchemaMeta, 'version')
        assert version is not None and version.value == '2', version and version.value
    in_app(check)
    assert glob.glob(os.path.join(env.tmp, '**', 'gw2ad.db.pre-v2.bak'), recursive=True), 'a copy was kept before upgrading'


def running_the_upgrade_again_changes_nothing():
    import database
    def again():
        before = (Integration.query.count(), SyncRule.query.count())
        database.run_migrations()
        return before, (Integration.query.count(), SyncRule.query.count())
    before, after = in_app(again)
    assert before == after == (2, 1), (before, after)


def api_writes_without_the_page_token_are_refused():
    r = H.client.post('/api/v2/integrations/1/test', json={})
    assert r.status_code == 403 and 'out of date' in (r.get_json() or {}).get('error', ''), r.status_code
    r = H.client.post('/api/v2/integrations/1/test', json={}, headers={'X-CSRF-Token': 'wrong'})
    assert r.status_code == 403
    r = H.client.post('/api/sync-preview', json={})
    assert r.status_code == 403, 'the original API routes are covered too'
    status, body = api('POST', '/api/v2/integrations/1/test', {})
    assert status == 200 and body['ok'] is True and 'steps' in body, body


def the_owner_needs_a_fresh_code_to_add_an_integration():
    good = {'provider': 'entra_id', 'name': 'corp.example.com',
            'config': {'tenant_id': TENANT, 'client_id': CLIENT, 'client_secret': ENTRA_SECRET}}
    status, body = api('POST', '/api/v2/integrations', good)
    assert status == 403 and body.get('code_required'), (status, body)
    status, body = api('POST', '/api/v2/integrations', dict(good, code='000000'))
    assert status == 403, 'a wrong code is refused'
    status, body = api('POST', '/api/v2/integrations', dict(good, provider='made_up', code=owner_code()))
    assert status == 400 and 'listed providers' in body['error'], body
    status, body = api('POST', '/api/v2/integrations', dict(good, config={'tenant_id': 'x', 'client_id': 'nope'}, code=owner_code()))
    assert status == 400 and body.get('problems'), body
    status, body = api('POST', '/api/v2/integrations', dict(good, code=owner_code()))
    assert status == 200 and body['success'], body
    assert ENTRA_SECRET not in json.dumps(body)


def secrets_are_encrypted_and_never_returned():
    row = in_app(lambda: Integration.query.filter_by(provider_type='entra_id').first())
    assert row.secret_blob and ENTRA_SECRET.encode() not in (row.secret_blob if isinstance(row.secret_blob, bytes) else row.secret_blob.encode())
    assert ENTRA_SECRET not in (row.config_json or '')
    for path in ('/api/v2/integrations', f'/api/v2/integrations/{row.id}'):
        text = H.GET(path).get_data(as_text=True)
        assert ENTRA_SECRET not in text, path
    data = H.GET(f'/api/v2/integrations/{row.id}').get_json()['integration']
    assert data.get('secrets_saved', {}).get('client_secret') is True, data
    assert ENTRA_SECRET not in json.dumps([a.details for a in in_app(lambda: AuditLog.query.all())])


def admins_and_staff_cannot_change_integrations():
    H.sign_in('boss2')                                           # an admin
    status, body = api('POST', '/api/v2/integrations', {'provider': 'ldap', 'name': 'x', 'code': H.fresh_code('boss2')})
    assert status == 403 and 'Owner' in body['error']
    status, _ = api('POST', '/api/v2/integrations/2/state', {'sync_enabled': False})
    assert status == 403
    status, body = api('POST', '/api/v2/integrations/2/test', {})
    assert status == 200, 'admins may run a read-only connection test'
    H.sign_in('viewer')
    status, _ = api('POST', '/api/v2/integrations/2/test', {})
    assert status == 403
    status, _ = api('POST', '/api/v2/rules', {'source_id': 1, 'destination_id': 3})
    assert status == 403
    data = H.GET('/api/v2/integrations').get_json()
    assert data['can_manage'] is False and all('config' not in i for i in data['integrations'])
    H.sign_in('admin')


def a_read_only_provider_refuses_writes():
    entra = in_app(lambda: Integration.query.filter_by(provider_type='entra_id').first())
    status, body = api('POST', f'/api/v2/directory/{entra.id}/users', {'email': 'a@corp.example.com', 'first_name': 'A', 'last_name': 'B'})
    assert status == 409 and 'does not support' in body['error'], (status, body)
    status, body = api('DELETE', f'/api/v2/directory/{entra.id}/groups/abc', {})
    assert status == 409


def the_sync_destination_is_read_only_in_directory():
    status, body = api('POST', '/api/v2/directory/2/users', {'email': 'new@example.com', 'first_name': 'N', 'last_name': 'U'})
    assert status == 409 and 'sync' in body['error'].lower(), (status, body)
    caps = H.GET('/api/v2/directory/2/capabilities').get_json()
    assert caps.get('write_block'), caps


def unknown_kinds_and_directories_are_refused():
    status, _ = api('POST', '/api/v2/directory/1/printers', {})
    assert status == 404
    status, _ = api('POST', '/api/v2/directory/999/users', {})
    assert status == 404
    status, _ = api('PUT', '/api/v2/directory/1/users/../../etc', {})
    assert status in (400, 404, 409)


def sync_rules_cannot_loop_or_share_a_destination():
    entra = in_app(lambda: Integration.query.filter_by(provider_type='entra_id').first())
    status, body = api('POST', '/api/v2/rules', {'source_id': 2, 'destination_id': 1, 'code': owner_code()})
    assert status == 400, ('a destination cannot be a source', body)
    status, body = api('POST', '/api/v2/rules', {'source_id': entra.id, 'destination_id': 2, 'code': owner_code()})
    assert status == 400, ('one rule per destination', body)
    status, body = api('POST', '/api/v2/rules', {'source_id': 1, 'destination_id': 1, 'code': owner_code()})
    assert status == 400
    status, body = api('POST', '/api/v2/rules', {'source_id': 1, 'destination_id': entra.id, 'code': owner_code()})
    assert status == 400, ('Entra ID is not a sync destination in this version', body)


def a_removal_that_would_break_a_rule_is_blocked():
    status, body = api('DELETE', '/api/v2/integrations/2', {'code': owner_code()})
    assert status == 409, 'the default connections stay'
    entra = in_app(lambda: Integration.query.filter_by(provider_type='entra_id').first())
    status, body = api('DELETE', f'/api/v2/integrations/{entra.id}', {'code': owner_code()})
    assert status == 200 and body['success'], body
    assert in_app(lambda: db.session.get(Integration, entra.id)) is None


def turning_things_off_is_free_turning_them_on_needs_a_code():
    status, body = api('POST', '/api/v2/integrations/1/state', {'sync_enabled': False})
    assert status == 200 and body['integration']['sync_enabled'] is False
    status, body = api('POST', '/api/v2/integrations/1/state', {'sync_enabled': True})
    assert status == 403 and body.get('code_required')
    status, body = api('POST', '/api/v2/integrations/1/state', {'sync_enabled': True, 'code': owner_code()})
    assert status == 200 and body['integration']['sync_enabled'] is True
    status, _ = api('POST', '/api/v2/integrations/1/state', {'nonsense': True})
    assert status == 400


def the_directory_lists_every_provider_with_its_name():
    data = H.GET('/api/v2/directory/users?per_page=100').get_json()
    kinds = {d['provider'] for r in data['items'] for d in r['directories']}
    assert {'google_workspace', 'active_directory'} <= kinds, kinds
    assert all('ref' not in r and all('ref' not in d for d in r['directories']) for r in data['items']), \
        'internal references stay on the server'
    # Someone in several directories (same email) is one row, with each directory listed
    emails = [r['email'].lower() for r in data['items'] if r.get('email')]
    assert len(emails) == len(set(emails)), 'a person is listed once across directories'
    multi = [r for r in data['items'] if len(r['directories']) > 1]
    assert multi, 'synced users show both directories'
    for r in multi:
        assert len({d['integration_id'] for d in r['directories']}) == len(r['directories'])
        assert all(d['email'].lower() == r['email'].lower() for d in r['directories'])
    summary = H.GET('/api/v2/directory/summary').get_json()
    assert summary['unique']['users'] == data['total'], (summary['unique'], data['total'])
    assert summary['totals']['users'] == sum(len(r['directories']) for r in data['items'])
    # One directory on its own is not merged
    gid = next(d['integration_id'] for r in multi for d in r['directories'] if d['provider'] == 'google_workspace')
    one = H.GET(f'/api/v2/directory/users?per_page=100&integration={gid}').get_json()
    assert all(len(r['directories']) == 1 and r['directories'][0]['integration_id'] == gid for r in one['items'])


def only_admins_can_export_the_directory():
    r = H.GET('/api/v2/directory/export.csv?kind=users')
    assert r.status_code == 200 and r.mimetype == 'text/csv'
    H.sign_in('helper')
    assert H.GET('/api/v2/directory/export.csv?kind=users').status_code == 403
    H.sign_in('admin')


def activity_needs_its_permission():
    assert H.GET('/activity').status_code == 200
    H.sign_in('viewer')
    assert H.GET('/activity').status_code == 403
    assert H.GET('/api/v2/activity').status_code == 403
    assert H.GET('/api/v2/activity/export.csv').status_code == 403
    H.sign_in('admin')


def activity_details_hide_secrets_and_the_export_is_safe():
    def plant():
        e = AuditLog(admin_username='admin', action='create_user', target='=HYPERLINK("http://x")', status='success')
        e.details = json.dumps({'email': 'x@example.com', 'password': 'hunter2', 'client_secret': 'abc', 'token': 'zzz', 'logs': ['…']})
        db.session.add(e)
        db.session.commit()
        return e.id
    entry_id = in_app(plant)
    d = H.GET(f'/api/v2/activity/{entry_id}').get_json()
    text = json.dumps(d)
    assert 'hunter2' not in text and '"abc"' not in text and 'zzz' not in text, text
    assert 'x@example.com' in text
    r = H.GET('/api/v2/activity/export.csv?category=directory')
    assert r.status_code == 200 and r.headers.get('Cache-Control') == 'no-store'
    rows = list(csv.reader(io.StringIO(r.get_data(as_text=True))))
    assert rows[0][0] == 'timestamp_utc' and 'details' not in rows[0]
    targets = [row[5] for row in rows[1:]]
    assert "'=HYPERLINK(\"http://x\")" in targets, targets[:5]
    assert 'hunter2' not in r.get_data(as_text=True)
    assert 'export_activity' in H.audit_actions(), 'the export itself is logged'


def activity_categories_filter():
    sync = H.GET('/api/v2/activity?category=auth&per_page=100').get_json()
    assert sync['items'] and all(r['category'] == 'auth' for r in sync['items'])
    one = H.GET('/api/v2/activity?result=failed&per_page=100').get_json()
    assert all(r['result'] == 'failed' for r in one['items'])
    bad = H.GET('/api/v2/activity?page=abc&per_page=-4')
    assert bad.status_code == 200


def the_four_pages_render():
    for path in ('/overview', '/directory', '/integrations', '/activity'):
        r = H.GET(path)
        page = H.html(r)
        assert r.status_code == 200 and 'anydirectory' in page and 'aria-current="page"' in page, path
        assert 'GWS2AD' not in page, path
        assert 'name="csrf-token"' in page
    assert H.location(H.GET('/')).endswith('/overview')


# ------------------------------------------------------------------ providers
class _View:
    def __init__(self, config, secrets, id=900):
        self.id, self.name, self.config, self.secrets = id, 'test', config, secrets


def entra_reads_users_with_recorded_answers():
    calls = []
    page2 = entra_id.GRAPH + '/users?$skiptoken=2'

    def fake(method, url, data=None, headers=None):
        calls.append((method, url))
        if 'oauth2/v2.0/token' in url:
            assert ENTRA_SECRET.encode() in data
            return 200, {'access_token': 'tok', 'expires_in': 3600}
        assert headers['Authorization'] == 'Bearer tok'
        if url == page2:
            return 200, {'value': [{'id': '2', 'displayName': 'Bo', 'userPrincipalName': 'bo@corp.example.com', 'accountEnabled': False}]}
        return 200, {'value': [{'id': '1', 'displayName': 'Al', 'mail': 'al@corp.example.com', 'givenName': 'Al'}],
                     '@odata.nextLink': page2}
    real, entra_id._http = entra_id._http, fake
    try:
        p = entra_id.EntraIdProvider(_View({'tenant_id': TENANT, 'client_id': CLIENT}, {'client_secret': ENTRA_SECRET}))
        users = p.list_users()
        assert [u.email for u in users] == ['al@corp.example.com', 'bo@corp.example.com']
        assert users[1].status == 'disabled'
        assert not p.supports(Cap.CREATE_USER) and p.supports(Cap.LIST_ADMIN_UNITS)
    finally:
        entra_id._http = real
        entra_id._tokens.clear()


def entra_refuses_a_next_page_on_another_host():
    def fake(method, url, data=None, headers=None):
        if 'token' in url:
            return 200, {'access_token': 'tok', 'expires_in': 3600}
        return 200, {'value': [], '@odata.nextLink': 'https://evil.example.net/steal'}
    real, entra_id._http = entra_id._http, fake
    try:
        p = entra_id.EntraIdProvider(_View({'tenant_id': TENANT, 'client_id': CLIENT}, {'client_secret': ENTRA_SECRET}, id=901))
        try:
            p.list_groups()
            raise AssertionError('should have stopped')
        except ProviderError as e:
            assert 'unexpected' in str(e)
    finally:
        entra_id._http = real
        entra_id._tokens.clear()


def entra_errors_never_echo_the_secret():
    def fake(method, url, data=None, headers=None):
        return 401, {'error': 'invalid_client', 'error_description': 'AADSTS7000215: Invalid client secret provided.\nTrace ID: x'}
    real, entra_id._http = entra_id._http, fake
    try:
        p = entra_id.EntraIdProvider(_View({'tenant_id': TENANT, 'client_id': CLIENT}, {'client_secret': ENTRA_SECRET}, id=902))
        result = p.test_connection()
        assert not result.ok and 'client secret is wrong' in result.message and ENTRA_SECRET not in result.message
        assert 'Trace ID' not in result.message
    finally:
        entra_id._http = real
        entra_id._tokens.clear()


def ldap_reads_from_an_in_memory_server():
    from ldap3 import Server, Connection, MOCK_SYNC, OFFLINE_SLAPD_2_4
    server = Server('ldap.example.org', get_info=OFFLINE_SLAPD_2_4)
    seed = Connection(server, user='cn=reader,dc=example,dc=org', password='pw', client_strategy=MOCK_SYNC)
    seed.strategy.add_entry('cn=reader,dc=example,dc=org', {'userPassword': 'pw', 'objectClass': ['simpleSecurityObject', 'organizationalRole'], 'cn': 'reader'})
    seed.strategy.add_entry('ou=People,dc=example,dc=org', {'objectClass': ['organizationalUnit'], 'ou': 'People'})
    seed.strategy.add_entry('uid=ada,ou=People,dc=example,dc=org', {
        'objectClass': ['inetOrgPerson'], 'uid': 'ada', 'cn': 'Ada L', 'sn': 'L', 'givenName': 'Ada', 'mail': 'ada@example.org'})
    seed.strategy.add_entry('cn=staff,dc=example,dc=org', {'objectClass': ['groupOfNames'], 'cn': 'staff',
                                                          'member': ['uid=ada,ou=People,dc=example,dc=org']})
    cfg = {'server': 'ldap.example.org', 'security': 'ldaps', 'base_dn': 'dc=example,dc=org', 'bind_dn': 'cn=reader,dc=example,dc=org'}
    p = ldap_directory.LdapProvider(_View(cfg, {'bind_password': 'pw'}))
    p._server_factory = lambda: server
    users = p.list_users()
    assert [u.email for u in users] == ['ada@example.org'] and users[0].ou == '/People', [(u.email, u.ou) for u in users]
    groups = p.list_groups()
    assert groups[0].name == 'staff' and groups[0].member_count == 1
    assert [o.name for o in p.list_ous()] == ['People']
    assert not p.supports(Cap.CREATE_USER)


def ldap_settings_refuse_plain_ldap_and_bad_filters():
    problems = ldap_directory.validate_config({'server': 'x', 'security': 'plain', 'base_dn': 'dc=x', 'bind_dn': 'cn=a',
                                               'user_filter': 'uid=*'}, {'bind_password': 'p'})
    text = ' '.join(problems)
    assert 'Plain LDAP is not allowed' in text and 'valid LDAP filter' in text
    assert ldap_directory.validate_config({'server': 'x', 'base_dn': 'dc=x', 'bind_dn': 'cn=a'}, {}), 'anonymous binds are refused'


def the_registry_describes_each_provider_without_secrets():
    keys = {t.key for t in registry.all_types()}
    assert {'google_workspace', 'active_directory', 'entra_id', 'ldap'} <= keys
    assert registry.get('made_up') is None
    pub = registry.get('entra_id').public()
    assert pub['status'] == 'read_only' and any(f['secret'] for f in pub['fields'])
    assert all('value' not in f for f in pub['fields'])


steps = [
    ("Sign in the test accounts", setup_accounts),
    ("The database upgrade made the defaults and a backup", the_database_upgrade_made_the_defaults_and_a_backup),
    ("Running the upgrade again changes nothing", running_the_upgrade_again_changes_nothing),
    ("API writes without the page token are refused", api_writes_without_the_page_token_are_refused),
    ("The Owner needs a fresh code to add an integration", the_owner_needs_a_fresh_code_to_add_an_integration),
    ("Secrets are encrypted and never returned", secrets_are_encrypted_and_never_returned),
    ("Admins and staff cannot change integrations", admins_and_staff_cannot_change_integrations),
    ("A read-only provider refuses writes", a_read_only_provider_refuses_writes),
    ("The sync destination is read-only in Directory", the_sync_destination_is_read_only_in_directory),
    ("Unknown kinds and directories are refused", unknown_kinds_and_directories_are_refused),
    ("Sync rules cannot loop or share a destination", sync_rules_cannot_loop_or_share_a_destination),
    ("A removal is blocked where it would break things", a_removal_that_would_break_a_rule_is_blocked),
    ("Turning off is free, turning on needs a code", turning_things_off_is_free_turning_them_on_needs_a_code),
    ("Directory lists every provider", the_directory_lists_every_provider_with_its_name),
    ("Only admins can export the directory", only_admins_can_export_the_directory),
    ("Activity needs its permission", activity_needs_its_permission),
    ("Activity hides secrets; the export is safe", activity_details_hide_secrets_and_the_export_is_safe),
    ("Activity filters", activity_categories_filter),
    ("The four pages render", the_four_pages_render),
    ("Entra ID reads users (recorded answers)", entra_reads_users_with_recorded_answers),
    ("Entra ID refuses a next page on another host", entra_refuses_a_next_page_on_another_host),
    ("Entra ID errors never echo the secret", entra_errors_never_echo_the_secret),
    ("LDAP reads from an in-memory server", ldap_reads_from_an_in_memory_server),
    ("LDAP settings refuse plain LDAP and bad filters", ldap_settings_refuse_plain_ldap_and_bad_filters),
    ("The registry describes providers without secrets", the_registry_describes_each_provider_without_secrets),
]

if __name__ == '__main__':
    T.finish(T.run(steps), len(steps), env.tmp)
