"""
providers/registry.py
=====================
The kinds of directory AnyDirectory knows about, what each needs to connect,
and how complete each one is. Adding a provider means: write a
DirectoryProvider subclass, then add one entry here.

status:
  'full'       read and write, can take part in sync rules
  'read_only'  connection test and reading only; no writes, no sync yet
"""
from dataclasses import dataclass, field

from .active_directory import ActiveDirectoryProvider
from .entra_id import EntraIdProvider, validate_config as entra_validate
from .google_workspace import GoogleWorkspaceProvider
from .ldap_directory import LdapProvider, validate_config as ldap_validate


@dataclass
class Field:
    name: str
    label: str
    kind: str = 'text'          # text | password | number | select | checkbox
    required: bool = True
    secret: bool = False        # stored encrypted, never sent back to the browser
    help: str = ''
    default: object = ''
    options: list = field(default_factory=list)
    max_length: int = 255


@dataclass
class ProviderType:
    key: str
    name: str
    icon: str
    status: str
    cls: type
    summary: str
    fields: list
    permissions: list
    validate: object = None
    notes: list = field(default_factory=list)

    @property
    def status_label(self):
        return {'full': 'Read and write', 'read_only': 'Read-only'}.get(self.status, self.status)

    def public(self):
        return {
            'key': self.key, 'name': self.name, 'icon': self.icon, 'status': self.status,
            'status_label': self.status_label, 'summary': self.summary, 'permissions': self.permissions,
            'notes': self.notes,
            'fields': [{'name': f.name, 'label': f.label, 'kind': f.kind, 'required': f.required, 'secret': f.secret,
                        'help': f.help, 'default': f.default, 'options': f.options, 'max_length': f.max_length}
                       for f in self.fields],
        }


def _gws_validate(config, secrets):
    problems = []
    if not (config.get('key_path') or '').strip():
        problems.append('The service account key path is required.')
    elif '..' in config['key_path'] or not config['key_path'].strip().lower().endswith('.json'):
        problems.append('The key path must point to a .json file in the keys folder (no "..").')
    if '@' not in (config.get('subject') or ''):
        problems.append('The delegated admin must be an email address.')
    return problems


def _ad_validate(config, secrets):
    problems = []
    for key, label in (('server', 'Domain controller'), ('base_dn', 'Base DN'), ('bind_dn', 'Service account')):
        if not (config.get(key) or '').strip():
            problems.append(f'{label} is required.')
    if config.get('base_dn') and 'dc=' not in config['base_dn'].lower():
        problems.append('The base DN must include the domain, for example OU=Sync,DC=corp,DC=example,DC=com.')
    if not secrets.get('bind_password'):
        problems.append('The service account password is required.')
    return problems


PROVIDERS = {
    'google_workspace': ProviderType(
        key='google_workspace', name='Google Workspace', icon='google', status='full', cls=GoogleWorkspaceProvider,
        summary='Users, groups and org units through the Admin SDK. Can be the source of a sync rule.',
        fields=[
            Field('key_path', 'Service account key file', help='Path on the server, inside the keys folder, for example keys/sa-key.json. The key never passes through the browser.', max_length=200),
            Field('subject', 'Delegated admin email', help='A super admin the service account acts as.', max_length=120),
            Field('customer', 'Customer ID', required=False, default='my_customer', max_length=40),
        ],
        permissions=['Service account with domain-wide delegation',
                     'Scopes: admin.directory.user, admin.directory.group, admin.directory.orgunit.readonly'],
        validate=_gws_validate,
        notes=['Org units are read-only (the delegated scope cannot change them).']),
    'active_directory': ProviderType(
        key='active_directory', name='Active Directory', icon='ad', status='full', cls=ActiveDirectoryProvider,
        summary='Users, groups and OUs over LDAPS (port 636). Can be the destination of a sync rule.',
        fields=[
            Field('server', 'Domain controller', help='Host name, for example dc01.corp.example.com. LDAPS on port 636.', max_length=200),
            Field('port', 'Port', kind='number', required=False, default=636),
            Field('base_dn', 'Base DN', help='Everything happens under this DN. A dedicated OU is safest.', max_length=250),
            Field('bind_dn', 'Service account', help='DN or user principal name, for example svc_anydirectory@corp.example.com.', max_length=200),
            Field('bind_password', 'Service account password', kind='password', secret=True),
            Field('tls_validate', 'Check the server certificate', kind='checkbox', required=False, default=True,
                  help='Leave on. Turn off only for a lab with a self-signed certificate.'),
            Field('tls_ca_file', 'CA certificate file (optional)', required=False, help='Path on the server to a PEM file, if your CA is not in the system store.', max_length=200),
        ],
        permissions=['A service account delegated on the base DN only',
                     'Create/delete user and group objects, write user attributes, reset password, delete OU objects'],
        validate=_ad_validate),
    'entra_id': ProviderType(
        key='entra_id', name='Microsoft Entra ID', icon='entra', status='read_only', cls=EntraIdProvider,
        summary='Users, groups and administrative units through Microsoft Graph. Read-only in this version.',
        fields=[
            Field('tenant_id', 'Tenant ID', help='Directory (tenant) ID, or the primary domain.', max_length=120),
            Field('client_id', 'Application (client) ID', max_length=60),
            Field('client_secret', 'Client secret', kind='password', secret=True),
        ],
        permissions=['Microsoft Graph application permissions with admin consent:',
                     'User.Read.All, Group.Read.All', 'AdministrativeUnit.Read.All (optional)'],
        validate=entra_validate,
        notes=['Read-only: no create, edit, delete or sync yet.',
               'Administrative units are shown as administrative units, never as OUs.']),
    'ldap': ProviderType(
        key='ldap', name='LDAP Directory', icon='ldap', status='read_only', cls=LdapProvider,
        summary='Users, groups and OUs from a generic LDAP server over LDAPS or StartTLS. Read-only in this version.',
        fields=[
            Field('server', 'Server', max_length=200),
            Field('security', 'Security', kind='select', default='ldaps', options=[['ldaps', 'LDAPS (636)'], ['starttls', 'StartTLS (389)']]),
            Field('port', 'Port', kind='number', required=False, default=''),
            Field('base_dn', 'Base DN', max_length=250),
            Field('bind_dn', 'Bind DN', help='A read-only service account.', max_length=250),
            Field('bind_password', 'Bind password', kind='password', secret=True),
            Field('user_filter', 'User filter', required=False, default='', help='Leave empty for inetOrgPerson / person.', max_length=250),
            Field('group_filter', 'Group filter', required=False, default='', help='Leave empty for groupOfNames / groupOfUniqueNames / posixGroup.', max_length=250),
            Field('tls_ca_file', 'CA certificate file (optional)', required=False, max_length=200),
        ],
        permissions=['A read-only bind account that can search the base DN'],
        validate=ldap_validate,
        notes=['Read-only: no create, edit, delete or sync yet.', 'Plain (unencrypted) LDAP is refused.']),
}


def get(key):
    return PROVIDERS.get(key)


def all_types():
    return list(PROVIDERS.values())
