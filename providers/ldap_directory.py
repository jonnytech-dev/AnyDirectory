"""
providers/ldap_directory.py
===========================
A generic LDAP directory (OpenLDAP, 389 Directory Server, FreeIPA, Samba,
JumpCloud LDAP, ...), through ldap3.

STATUS: read-only. This version binds, reads users, groups and organizational
units, and tests the connection. It does not write to the directory and cannot
be a sync source or destination yet. Tested with ldap3's offline mock server
(tests/test_providers.py), not against your server: run Test connection first.

Transport: LDAPS (port 636) or StartTLS (port 389) only, with the server
certificate checked against the system store or a CA file you give. Plain,
unencrypted LDAP is refused: the bind password would cross the network in the clear.

Least privilege: bind as a read-only service account that can search the base DN.
"""
import ssl

from .base import (Cap, ConnectionResult, DirectoryGroup, DirectoryOU, DirectoryProvider,
                   DirectoryUser, ProviderError)

DEFAULTS = {
    'user_filter': '(|(objectClass=inetOrgPerson)(objectClass=person))',
    'group_filter': '(|(objectClass=groupOfNames)(objectClass=groupOfUniqueNames)(objectClass=posixGroup))',
}
_ATTRS_USER = ['uid', 'cn', 'mail', 'givenName', 'sn', 'displayName', 'memberOf', 'nsAccountLock', 'pwdAccountLockedTime']
_ATTRS_GROUP = ['cn', 'description', 'mail', 'member', 'uniqueMember', 'memberUid']


def validate_config(config, secrets):
    problems = []
    if not (config.get('server') or '').strip():
        problems.append('Server host name is required.')
    if (config.get('security') or 'ldaps') not in ('ldaps', 'starttls'):
        problems.append('Security must be LDAPS or StartTLS. Plain LDAP is not allowed.')
    if not (config.get('base_dn') or '').strip():
        problems.append('Base DN is required.')
    if not (config.get('bind_dn') or '').strip() or not (secrets.get('bind_password') or ''):
        problems.append('A bind DN and its password are required (anonymous binds are not used).')
    for key in ('user_filter', 'group_filter'):
        v = (config.get(key) or '').strip()
        if v and not (v.startswith('(') and v.endswith(')') and v.count('(') == v.count(')')):
            problems.append(f'The {key.replace("_", " ")} must be a valid LDAP filter in parentheses.')
    return problems


def _first(entry, attr):
    vals = entry.get(attr) or []
    if isinstance(vals, (list, tuple)):
        return str(vals[0]) if vals else ''
    return str(vals)


class LdapProvider(DirectoryProvider):
    type_key = 'ldap'
    display_name = 'LDAP Directory'

    # Tests set this to an ldap3 MOCK_SYNC strategy server
    _server_factory = None

    def capabilities(self):
        return {Cap.TEST_CONNECTION, Cap.LIST_USERS, Cap.LIST_GROUPS, Cap.LIST_OUS}

    def _connection(self):
        from ldap3 import ALL, Connection, Server, Tls
        c, s = self.integration.config, self.integration.secrets
        problems = validate_config(c, s)
        if problems:
            raise ProviderError(' '.join(problems))
        security = c.get('security') or 'ldaps'
        tls = Tls(validate=ssl.CERT_REQUIRED, version=ssl.PROTOCOL_TLS_CLIENT,
                  ca_certs_file=c.get('tls_ca_file') or None)
        port = int(c.get('port') or (636 if security == 'ldaps' else 389))
        if self._server_factory:
            server = self._server_factory()
        else:
            server = Server(c['server'].strip(), port=port, use_ssl=(security == 'ldaps'), tls=tls,
                            get_info=ALL, connect_timeout=10)
        try:
            if self._server_factory:
                from ldap3 import MOCK_SYNC
                conn = Connection(server, user=c['bind_dn'], password=s['bind_password'], client_strategy=MOCK_SYNC)
                conn.bind()
            else:
                conn = Connection(server, user=c['bind_dn'], password=s['bind_password'], receive_timeout=15,
                                  auto_bind=False, raise_exceptions=False)
                conn.open()
                if security == 'starttls' and not conn.start_tls():
                    raise ProviderError('The server did not accept StartTLS, so nothing was sent.')
                if not conn.bind():
                    raise ProviderError(f"The bind was refused: {conn.result.get('description', '')}.")
        except ProviderError:
            raise
        except Exception as e:
            raise ProviderError(f'Could not connect to the LDAP server: {str(e)[:200]}')
        return conn

    def _search(self, conn, flt, attrs):
        from ldap3 import SUBTREE
        base = self.integration.config['base_dn'].strip()
        # Ask only for attributes this server's schema defines: nsAccountLock (389 DS),
        # memberOf and pwdAccountLockedTime (OpenLDAP overlays) are not everywhere,
        # and ldap3 refuses the whole search when one is unknown.
        schema = getattr(conn.server, 'schema', None)
        known = getattr(schema, 'attribute_types', None) if schema else None
        if known:
            attrs = [a for a in attrs if a in known] or ['cn']
        found, cookie = [], None
        while True:                     # every page, not only the first 500
            conn.search(base, flt, search_scope=SUBTREE, attributes=attrs, paged_size=500, paged_cookie=cookie)
            found.extend((e.entry_dn, e.entry_attributes_as_dict) for e in conn.entries)
            controls = (getattr(conn, 'result', None) or {}).get('controls') or {}
            cookie = ((controls.get('1.2.840.113556.1.4.319') or {}).get('value') or {}).get('cookie')
            if not cookie:
                return found

    def test_connection(self):
        if self.demo:
            return ConnectionResult(True, 'Demo data: no connection is made in Demo mode.', [('Demo', True, 'Sample data')])
        try:
            conn = self._connection()
            n = len(self._search(conn, self.integration.config.get('user_filter') or DEFAULTS['user_filter'], ['cn']))
            conn.unbind()
            return ConnectionResult(True, f'Bound over TLS and read {n} user(s).', [('LDAP bind (TLS)', True, 'OK'), ('Read users', True, f'{n} found')])
        except ProviderError as e:
            return ConnectionResult(False, str(e)[:300], [('LDAP', False, str(e)[:300])])

    def list_users(self):
        if self.demo:
            from .demo_fixtures import ldap_users
            return ldap_users()
        conn = self._connection()
        base = self.integration.config['base_dn'].strip()
        rows = self._search(conn, self.integration.config.get('user_filter') or DEFAULTS['user_filter'], _ATTRS_USER)
        conn.unbind()
        from .active_directory import human_path
        out = []
        for dn, a in rows:
            locked = _first(a, 'nsAccountLock').lower() == 'true' or bool(a.get('pwdAccountLockedTime'))
            out.append(DirectoryUser(
                id=dn, display_name=_first(a, 'displayName') or _first(a, 'cn') or _first(a, 'uid'),
                email=_first(a, 'mail'), first_name=_first(a, 'givenName'), last_name=_first(a, 'sn'),
                ou=human_path(dn.split(',', 1)[1], base) if ',' in dn else '',
                status='disabled' if locked else 'active',
                groups=[g.split(',', 1)[0].split('=', 1)[-1] for g in (a.get('memberOf') or [])],
                ref={'dn': dn, 'uid': _first(a, 'uid')}))
        return out

    def list_groups(self):
        if self.demo:
            from .demo_fixtures import ldap_groups
            return ldap_groups()
        conn = self._connection()
        rows = self._search(conn, self.integration.config.get('group_filter') or DEFAULTS['group_filter'], _ATTRS_GROUP)
        conn.unbind()
        return [DirectoryGroup(id=dn, name=_first(a, 'cn'), email=_first(a, 'mail'), description=_first(a, 'description'),
                               member_count=len(a.get('member') or a.get('uniqueMember') or a.get('memberUid') or []),
                               ref={'dn': dn}) for dn, a in rows]

    def list_ous(self):
        if self.demo:
            from .demo_fixtures import ldap_ous
            return ldap_ous()
        conn = self._connection()
        base = self.integration.config['base_dn'].strip()
        rows = self._search(conn, '(objectClass=organizationalUnit)', ['ou'])
        conn.unbind()
        from .active_directory import human_path
        return [DirectoryOU(id=dn, name=_first(a, 'ou') or dn.split(',', 1)[0].split('=', 1)[-1],
                            path=human_path(dn, base), parent=dn.split(',', 1)[1] if ',' in dn else '', ref={'dn': dn})
                for dn, a in rows if dn.strip().lower() != base.lower()]
