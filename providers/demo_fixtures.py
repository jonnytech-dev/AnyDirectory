"""
providers/demo_fixtures.py
==========================
Read-only sample data for integrations added while the app is in Demo mode.

The default Google Workspace and Active Directory integrations use the full,
writable sample company in mock_connectors.py. Any integration you ADD in Demo
mode (a second Google tenant, another AD domain, Entra ID, LDAP) shows this
small fixed data set instead. It is clearly fictional, it is labeled "Demo
data" everywhere, it never changes, and nothing here talks to a network.
These fixtures are separate from the live provider code on purpose.
"""
from .base import DirectoryGroup, DirectoryOU, DirectoryUser

DOMAIN = 'example.org'

_PEOPLE = [
    ('Avery', 'Simmons', 'Engineering'), ('Blake', 'Turner', 'Engineering'), ('Casey', 'Chen', 'Product'),
    ('Dakota', 'Lee', 'Marketing'), ('Emerson', 'Reed', 'Finance'), ('Jordan', 'Mills', 'Operations'),
    ('Riley', 'Patel', 'Sales'), ('Sam', 'Brooks', 'IT'),
]


def _email(first, last):
    return f'{first.lower()}.{last.lower()}@{DOMAIN}'


def entra_users():
    return [DirectoryUser(id=f'demo-entra-{i}', display_name=f'{f} {l}', email=_email(f, l), first_name=f, last_name=l,
                          ou='', status='disabled' if f == 'Emerson' else 'active',
                          groups=['All staff'] + ([dept] if dept in ('Engineering', 'IT') else []),
                          ref={'objectId': f'00000000-0000-4000-8000-00000000000{i}', 'demo': True})
            for i, (f, l, dept) in enumerate(_PEOPLE)]


def entra_groups():
    return [DirectoryGroup(id='demo-entra-g1', name='All staff', email=f'allstaff@{DOMAIN}', description='Everyone', member_count=8, ref={'demo': True}),
            DirectoryGroup(id='demo-entra-g2', name='Engineering', email=f'engineering@{DOMAIN}', description='', member_count=2, ref={'demo': True}),
            DirectoryGroup(id='demo-entra-g3', name='IT', email='', description='Help desk and infrastructure', member_count=1, ref={'demo': True})]


def entra_admin_units():
    return [DirectoryOU(id='demo-au-1', name='North region', kind='administrative_unit', ref={'demo': True}),
            DirectoryOU(id='demo-au-2', name='South region', kind='administrative_unit', ref={'demo': True})]


_LDAP_BASE = 'dc=example,dc=org'


def ldap_users():
    return [DirectoryUser(id=f'uid={f.lower()},ou={dept},ou=people,{_LDAP_BASE}', display_name=f'{f} {l}', email=_email(f, l),
                          first_name=f, last_name=l, ou=f'/people/{dept}', status='active', groups=['staff'],
                          ref={'dn': f'uid={f.lower()},ou={dept},ou=people,{_LDAP_BASE}', 'demo': True})
            for f, l, dept in _PEOPLE[:5]]


def ldap_groups():
    return [DirectoryGroup(id=f'cn=staff,ou=groups,{_LDAP_BASE}', name='staff', description='All staff', member_count=5, ref={'demo': True}),
            DirectoryGroup(id=f'cn=admins,ou=groups,{_LDAP_BASE}', name='admins', description='', member_count=1, ref={'demo': True})]


def ldap_ous():
    out = [DirectoryOU(id=f'ou=people,{_LDAP_BASE}', name='people', path='/people', parent=_LDAP_BASE, ref={'demo': True}),
           DirectoryOU(id=f'ou=groups,{_LDAP_BASE}', name='groups', path='/groups', parent=_LDAP_BASE, ref={'demo': True})]
    for dept in sorted({d for _, _, d in _PEOPLE[:5]}):
        out.append(DirectoryOU(id=f'ou={dept},ou=people,{_LDAP_BASE}', name=dept, path=f'/people/{dept}',
                               parent=f'ou=people,{_LDAP_BASE}', ref={'demo': True}))
    return out


class _ReadOnly:
    """A stand-in connector with read methods only. Every write says why it cannot be done."""

    def __getattr__(self, name):
        if name.startswith(('create_', 'update_', 'delete_', 'add_', 'remove_', 'move_')):
            def refuse(*a, **k):
                raise Exception('This is read-only demo data. Nothing can be changed here.')
            return refuse
        raise AttributeError(name)


class FixtureGWS(_ReadOnly):
    def __init__(self):
        self.cfg = {'customer': 'demo'}

    def get_all_users(self):
        return [{'email': u.email, 'firstName': u.first_name, 'lastName': u.last_name, 'fullName': u.display_name,
                 'orgUnitPath': '/' + dept, 'suspended': False} for u, (_, _, dept) in zip(entra_users(), _PEOPLE)]

    def get_all_groups(self):
        return [{'email': g.email or f'{g.name.lower().replace(" ", "")}@{DOMAIN}', 'name': g.name, 'description': g.description}
                for g in entra_groups()]

    def get_group_members(self, group_email):
        users = self.get_all_users()
        return [u['email'] for u in users] if group_email.startswith('allstaff') else []

    def get_all_org_units(self):
        return [{'path': '/' + d, 'name': d, 'parentPath': '/'} for d in sorted({d for _, _, d in _PEOPLE})]


class FixtureAD(_ReadOnly):
    def __init__(self):
        self.cfg = {'base_dn': 'OU=Managed,DC=branch,DC=example,DC=org', 'users_ou_name': 'Users', 'groups_ou_name': 'Groups'}

    def get_all_users(self):
        base = self.cfg['base_dn']
        return [{'email': u.email, 'firstName': u.first_name, 'lastName': u.last_name, 'displayName': u.display_name,
                 'samAccountName': u.first_name.lower(), 'dn': f'CN={u.display_name},OU=Users,{base}', 'disabled': False}
                for u in entra_users()[:4]]

    def get_all_groups(self):
        base = self.cfg['base_dn']
        return [{'samAccountName': 'Staff', 'description': 'All staff', 'email': '',
                 'members': [u['dn'] for u in self.get_all_users()], 'dn': f'CN=Staff,OU=Groups,{base}'}]

    def list_ous(self):
        base = self.cfg['base_dn']
        return [base, f'OU=Users,{base}', f'OU=Groups,{base}']

    # The administrator checks ask every sync destination. Nobody in this demo data is an
    # administrator; group names follow AD's own rules.
    def protected_user_reason(self, email):
        return None

    def protected_group_reason(self, sam_name):
        from ad_connector import ADConnector
        return ADConnector.NAME_REASON if ADConnector.is_protected_name(sam_name) else None

    @staticmethod
    def sanitize_samaccountname(raw, max_len=20):
        from ad_connector import ADConnector
        return ADConnector.sanitize_samaccountname(raw, max_len)


def fixture_connector(integration):
    return FixtureGWS() if integration.provider_type == 'google_workspace' else FixtureAD()
