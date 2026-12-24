"""
providers/active_directory.py
=============================
Active Directory over LDAPS (ad_connector.py). No agent is installed on the
domain controller; everything is plain LDAP over TLS on port 636.

The default integration uses the settings saved by setup_secrets.py and the
Demo / Live switch. Extra AD integrations store their own settings; the bind
password is kept encrypted and never shown again.

Everything happens under the integration's base DN. Give the service account
rights on that OU only (docs/going-live.md, "Delegate permissions"):
create/delete user and group objects, write the user attributes the app sets,
reset password, and delete OU objects (for removing empty OUs).

When an AD integration is the destination of a sync rule, it follows the
source. The Directory page then treats it as read-only (see directory_service),
so a manual change cannot be silently undone, or cause a deletion, at the next sync.
"""
import threading

from .base import (Cap, ConnectionResult, DirectoryGroup, DirectoryOU, DirectoryProvider,
                   DirectoryUser, ProviderError)

_local = threading.local()


def _rdn_value(dn):
    return dn.split(',', 1)[0].split('=', 1)[-1].replace('\\,', ',')


def human_path(dn, base_dn):
    """'OU=Users,OU=Staff,<base>' -> '/Staff/Users'. Anything outside the base keeps its DN."""
    low, base = dn.strip().lower(), base_dn.strip().lower()
    if low == base:
        return '/'
    if not low.endswith(',' + base):
        return dn
    inner = dn.strip()[:len(dn.strip()) - len(base_dn.strip()) - 1]
    parts = [p.split('=', 1)[-1] for p in inner.split(',') if p.strip().upper().startswith(('OU=', 'CN='))]
    return '/' + '/'.join(reversed(parts))


class ActiveDirectoryProvider(DirectoryProvider):
    type_key = 'active_directory'
    display_name = 'Active Directory'

    def capabilities(self):
        if self.demo and self.integration.config_source != 'legacy':
            # Integrations added in Demo mode show fixed, read-only sample data
            return {Cap.TEST_CONNECTION, Cap.LIST_USERS, Cap.LIST_GROUPS, Cap.LIST_OUS}
        caps = {Cap.TEST_CONNECTION, Cap.LIST_USERS, Cap.LIST_GROUPS, Cap.LIST_OUS,
                Cap.CREATE_USER, Cap.UPDATE_USER, Cap.DELETE_USER, Cap.SET_PASSWORD,
                Cap.CREATE_GROUP, Cap.UPDATE_GROUP, Cap.DELETE_GROUP, Cap.MANAGE_MEMBERS,
                Cap.CREATE_OU, Cap.DELETE_OU, Cap.SYNC_DESTINATION}
        if self.integration.config_source == 'legacy':
            caps.add(Cap.PASSWORD_RESET_DESTINATION)
        return caps

    def connector(self):
        if self.integration.config_source == 'legacy':
            from ad_connector import get_ad_connector
            return get_ad_connector()
        if self.demo:
            from .demo_fixtures import fixture_connector
            return fixture_connector(self.integration)
        c, s = self.integration.config, self.integration.secrets
        cfg = {
            'server': c.get('server'), 'port': int(c.get('port') or 636), 'base_dn': c.get('base_dn'),
            'bind_dn': c.get('bind_dn'), 'bind_password': s.get('bind_password'),
            'users_ou_name': c.get('users_ou_name') or 'Users', 'groups_ou_name': c.get('groups_ou_name') or 'Groups',
            'tls_validate': c.get('tls_validate', True), 'tls_ca_file': c.get('tls_ca_file') or None,
        }
        cache = getattr(_local, 'conns', None)
        if cache is None:
            cache = _local.conns = {}
        key = (self.integration.id, tuple(sorted((k, str(v)) for k, v in cfg.items())))
        if key not in cache:
            from ad_connector import ADConnector
            cache[key] = ADConnector(cfg)
            return cache[key]
        return cache[key].ensure_alive()          # the DC may have closed it while idle

    def base_dn(self):
        return self.connector().cfg.get('base_dn', '')

    def tls_verified(self):
        """False while LDAPS certificates are not checked (the default integration's GWS2AD default)"""
        if self.demo:
            if self.integration.config_source == 'legacy':
                return None
            try:
                cfg = self.connector().cfg             # sample data: nothing is contacted
            except Exception:
                return None
        elif self.integration.config_source == 'legacy':
            import config                              # read the settings; never connect just to look
            cfg = config.AD_CONFIG
        else:
            c = self.integration.config
            cfg = {'tls_validate': c.get('tls_validate', True), 'tls_ca_file': c.get('tls_ca_file')}
        return bool(cfg.get('tls_validate') or cfg.get('tls_ca_file'))

    # ---- read
    def test_connection(self):
        if self.demo and self.integration.config_source != 'legacy':
            return ConnectionResult(True, 'Demo data: no connection is made in Demo mode.', [('Demo', True, 'Sample data')])
        try:
            conn = self.connector()
            users = conn.get_all_users()
        except Exception as e:
            from ad_connector import friendly_ad_error
            return ConnectionResult(False, friendly_ad_error(e)[:300], [('Active Directory', False, friendly_ad_error(e)[:300])])
        checks = [('Active Directory', True, f'Signed in over LDAPS and read {len(users)} user(s) under the base DN.')]
        message = f'Signed in over LDAPS and read {len(users)} user(s).'
        if getattr(conn, 'conn', None) is None or self.demo:
            checks.append(('Permissions', True, 'Skipped in Demo mode (sample data).'))
            return ConnectionResult(True, message, checks)
        # What the service account may do, read-only (ad_permissions.py)
        import ad_permissions
        try:
            perms = ad_permissions.check(conn)
        except Exception as e:
            perms = [('Permissions', 'unknown', f'Could not be checked: {str(e)[:200]}')]
        checks += [(label, status != 'missing', ('Not checked: ' if status == 'unknown' else '') + detail)
                   for label, status, detail in perms]
        # Signed in is still a working connection; missing rights are reported, not hidden
        return ConnectionResult(True, f'{message} {ad_permissions.summary(perms)}'[:300], checks)

    def _groups_raw(self):
        try:
            return self.connector().get_all_groups()
        except Exception as e:
            raise ProviderError(f'Active Directory could not list groups: {str(e)[:200]}')

    def list_users(self):
        try:
            conn = self.connector()
            users = conn.get_all_users()
        except Exception as e:
            raise ProviderError(f'Active Directory could not list users: {str(e)[:200]}')
        base = conn.cfg.get('base_dn', '')
        groups_by_member = {}
        for g in self._groups_raw():
            for m in g.get('members', []):
                groups_by_member.setdefault(m.strip().lower(), []).append(g.get('samAccountName', ''))
        out = []
        for u in users:
            dn = u.get('dn', '')
            parent = dn.split(',', 1)[1] if ',' in dn else ''
            name = u.get('displayName') or f"{u.get('firstName', '')} {u.get('lastName', '')}".strip() or u['email']
            out.append(DirectoryUser(
                id=u['email'], display_name=name, email=u['email'], first_name=u.get('firstName', ''),
                last_name=u.get('lastName', ''), ou=human_path(parent, base) if parent else '',
                status='disabled' if u.get('disabled') else 'active',
                groups=sorted(groups_by_member.get(dn.strip().lower(), [])),
                ref={'dn': dn, 'sAMAccountName': u.get('samAccountName', '')}))
        return out

    def list_groups(self):
        return [DirectoryGroup(id=g.get('samAccountName', ''), name=g.get('samAccountName', ''),
                               email=g.get('email', ''), description=(g.get('description') or '').strip(),
                               member_count=len(g.get('members', [])),
                               ref={'dn': g.get('dn', ''), 'sAMAccountName': g.get('samAccountName', '')})
                for g in self._groups_raw()]

    def group_members(self, group_id):
        conn = self.connector()
        by_dn = {u['dn'].strip().lower(): u['email'] for u in conn.get_all_users() if u.get('dn')}
        for g in self._groups_raw():
            if g.get('samAccountName') == group_id:
                return [by_dn[m.strip().lower()] for m in g.get('members', []) if m.strip().lower() in by_dn]
        return []

    def list_ous(self):
        try:
            conn = self.connector()
            dns = conn.list_ous()
        except Exception as e:
            raise ProviderError(f'Active Directory could not list organizational units: {str(e)[:200]}')
        base = conn.cfg.get('base_dn', '')
        out = [DirectoryOU(id=base, name=_rdn_value(base) if base.upper().startswith('OU=') else base,
                           path='/', parent='', ref={'dn': base, 'protected': True})]
        for dn in sorted(dns, key=lambda d: (len(d.split(',')), d.lower())):
            if dn.strip().lower() == base.strip().lower():
                continue
            out.append(DirectoryOU(id=dn, name=_rdn_value(dn), path=human_path(dn, base),
                                   parent=dn.split(',', 1)[1] if ',' in dn else '', ref={'dn': dn}))
        return out
