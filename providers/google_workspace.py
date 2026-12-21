"""
providers/google_workspace.py
=============================
Google Workspace, through the Admin SDK Directory API (gws_connector.py).

The default integration uses the settings saved by setup_secrets.py and the
existing Demo / Live switch: Demo is the in-memory sample company, Live is the
real tenant. Extra Google Workspace integrations store their own settings
(service account key path on the server, delegated admin, customer ID).

Required Google setup (docs/going-live.md): a service account with domain-wide
delegation and these scopes:
  admin.directory.user, admin.directory.group, admin.directory.orgunit.readonly
Org units are read-only on purpose (that scope cannot change them), so OU
create / rename / move / delete are not offered for Google Workspace.
"""
import threading

from .base import (Cap, ConnectionResult, DirectoryGroup, DirectoryOU, DirectoryProvider,
                   DirectoryUser, ProviderError)

_local = threading.local()


class GoogleWorkspaceProvider(DirectoryProvider):
    type_key = 'google_workspace'
    display_name = 'Google Workspace'

    def capabilities(self):
        if self.demo and self.integration.config_source != 'legacy':
            # Integrations added in Demo mode show fixed, read-only sample data
            return {Cap.TEST_CONNECTION, Cap.LIST_USERS, Cap.LIST_GROUPS, Cap.LIST_OUS}
        caps = {Cap.TEST_CONNECTION, Cap.LIST_USERS, Cap.LIST_GROUPS, Cap.LIST_OUS,
                Cap.CREATE_USER, Cap.UPDATE_USER, Cap.DELETE_USER, Cap.MOVE_USER, Cap.SET_PASSWORD,
                Cap.CREATE_GROUP, Cap.UPDATE_GROUP, Cap.DELETE_GROUP, Cap.MANAGE_MEMBERS, Cap.SYNC_SOURCE}
        if self.integration.config_source == 'legacy':
            caps.add(Cap.PASSWORD_RESET_DESTINATION)
        return caps

    # ---- the underlying connector (also used by the sync engine)
    def connector(self):
        if self.integration.config_source == 'legacy':
            from gws_connector import get_gws_connector
            return get_gws_connector()
        if self.demo:
            from .demo_fixtures import fixture_connector
            return fixture_connector(self.integration)
        cfg = {
            'key_path': self.integration.config.get('key_path'),
            'subject': self.integration.config.get('subject'),
            'customer': self.integration.config.get('customer') or 'my_customer',
        }
        import paths
        cfg['key_path'] = paths.resolve_key_path(cfg['key_path'])
        cache = getattr(_local, 'conns', None)
        if cache is None:
            cache = _local.conns = {}
        key = (self.integration.id, tuple(sorted(cfg.items())))
        if key not in cache:
            from gws_connector import GWSConnector
            cache[key] = GWSConnector(cfg)
        return cache[key]

    def cache(self):
        import integrations
        return integrations.gws_cache(self)

    # ---- read
    def test_connection(self):
        if self.demo and self.integration.config_source != 'legacy':
            return ConnectionResult(True, 'Demo data: no connection is made in Demo mode.', [('Demo', True, 'Sample data')])
        try:
            conn = self.connector()
            users = conn.get_all_users()
            return ConnectionResult(True, f'Signed in and read {len(users)} user(s).',
                                    [('Google Workspace', True, f'{len(users)} user(s) readable')])
        except Exception as e:
            import connection_test
            return ConnectionResult(False, connection_test._hint_google(str(e))[:300],
                                    [('Google Workspace', False, connection_test._hint_google(str(e))[:300])])

    def list_users(self):
        snap = self.cache().snapshot()
        out = []
        for u in snap['users']:
            out.append(DirectoryUser(
                id=u['email'], display_name=u.get('fullName') or u['email'], email=u['email'],
                first_name=u.get('firstName', ''), last_name=u.get('lastName', ''),
                ou=u.get('orgUnitPath') or '/', status='suspended' if u.get('suspended') else 'active',
                groups=list(u.get('memberOfNames') or []),
                ref={'primaryEmail': u['email'], 'orgUnitPath': u.get('orgUnitPath') or '/',
                     'memberOf': list(u.get('memberOf') or [])}))
        return out

    def list_groups(self):
        snap = self.cache().snapshot()
        return [DirectoryGroup(id=g['email'], name=g.get('name') or g['email'], email=g['email'],
                               description=g.get('description') or '', member_count=g.get('memberCount', 0),
                               ref={'groupKey': g['email']}) for g in snap['groups']]

    def group_members(self, group_id):
        return list(self.cache().snapshot()['group_members_map'].get(group_id, []))

    def list_ous(self):
        try:
            ous = self.connector().get_all_org_units()
        except Exception as e:
            raise ProviderError(f'Google Workspace could not list organizational units: {str(e)[:200]}')
        out = [DirectoryOU(id='/', name='Root (top level)', path='/', parent='', ref={'orgUnitPath': '/'})]
        for o in sorted(ous, key=lambda o: o.get('path', '')):
            out.append(DirectoryOU(id=o['path'], name=o.get('name') or o['path'], path=o['path'],
                                   parent=o.get('parentPath') or '/', ref={'orgUnitPath': o['path']}))
        return out
