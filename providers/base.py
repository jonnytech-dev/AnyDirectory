"""
providers/base.py
=================
The contract every directory integration follows.

A provider is one kind of directory (Google Workspace, Active Directory,
Microsoft Entra ID, generic LDAP). An *integration* is one configured
connection to such a directory, stored in the database (see integrations.py).
A provider object is made for one integration at a time.

Rules every provider keeps:
  - test_connection() is read-only. It signs in and reads one small thing.
  - capabilities() says exactly what this provider (for this integration) can
    do. Anything not listed raises UnsupportedOperation; nothing is faked.
  - Records come back as DirectoryUser / DirectoryGroup / DirectoryOU. The
    normalized fields are for display and filtering. The provider's own
    identifiers and attributes stay in `ref` and are never mixed in.
  - Secrets never appear in records, results or messages.
"""
from dataclasses import dataclass, field, asdict
from typing import Optional


class Cap:
    """Capability names. A set of these describes what an integration can do."""
    TEST_CONNECTION = 'test_connection'
    LIST_USERS = 'list_users'
    LIST_GROUPS = 'list_groups'
    LIST_OUS = 'list_ous'                     # Google org units, AD / LDAP organizational units
    LIST_ADMIN_UNITS = 'list_admin_units'     # Microsoft Entra administrative units (not OUs)
    CREATE_USER = 'create_user'
    UPDATE_USER = 'update_user'
    DELETE_USER = 'delete_user'
    MOVE_USER = 'move_user'                   # change a user's OU
    SET_PASSWORD = 'set_password'
    CREATE_GROUP = 'create_group'
    UPDATE_GROUP = 'update_group'
    DELETE_GROUP = 'delete_group'
    MANAGE_MEMBERS = 'manage_members'
    CREATE_OU = 'create_ou'
    RENAME_OU = 'rename_ou'
    MOVE_OU = 'move_ou'
    DELETE_OU = 'delete_ou'
    SYNC_SOURCE = 'sync_source'               # can be the source of a sync rule
    SYNC_DESTINATION = 'sync_destination'     # can be written by a sync rule
    PASSWORD_RESET_DESTINATION = 'password_reset_destination'

    LABELS = {
        'test_connection': 'Connection test', 'list_users': 'Read users', 'list_groups': 'Read groups',
        'list_ous': 'Read organizational units', 'list_admin_units': 'Read administrative units',
        'create_user': 'Create users', 'update_user': 'Edit users', 'delete_user': 'Delete users',
        'move_user': 'Move users between OUs', 'set_password': 'Set passwords',
        'create_group': 'Create groups', 'update_group': 'Edit groups', 'delete_group': 'Delete groups',
        'manage_members': 'Manage group members', 'create_ou': 'Create OUs', 'rename_ou': 'Rename OUs',
        'move_ou': 'Move OUs', 'delete_ou': 'Delete empty OUs', 'sync_source': 'Sync source',
        'sync_destination': 'Sync destination', 'password_reset_destination': 'Self-service password reset',
    }

    READ = frozenset({TEST_CONNECTION, LIST_USERS, LIST_GROUPS})


class UnsupportedOperation(Exception):
    """The provider (or this integration's policy) does not allow this operation."""


class ProviderError(Exception):
    """The directory refused or could not be reached. The message is safe to show an admin."""


@dataclass
class ConnectionResult:
    ok: bool
    message: str
    checks: list = field(default_factory=list)   # [(label, ok, detail)]

    def public_steps(self):
        return [{'label': label, 'ok': bool(ok), 'detail': (detail or '')[:300]} for label, ok, detail in self.checks]


@dataclass
class DirectoryUser:
    id: str                      # stable key within this integration (email, DN, object id...)
    display_name: str
    email: str = ''
    first_name: str = ''
    last_name: str = ''
    ou: str = ''                 # org unit path or OU name, for display
    status: str = 'active'       # active | suspended | disabled | unknown
    groups: list = field(default_factory=list)       # group display names
    ref: dict = field(default_factory=dict)          # provider-specific identifiers, never shown as-is

    def to_dict(self):
        return asdict(self)


@dataclass
class DirectoryGroup:
    id: str
    name: str
    email: str = ''
    description: str = ''
    member_count: Optional[int] = None
    ref: dict = field(default_factory=dict)

    def to_dict(self):
        return asdict(self)


@dataclass
class DirectoryOU:
    id: str                      # path or DN
    name: str
    path: str = ''               # human path, e.g. /Staff/Facilities
    parent: str = ''             # parent id ('' for top level)
    kind: str = 'ou'             # ou | administrative_unit
    ref: dict = field(default_factory=dict)

    def to_dict(self):
        return asdict(self)


class DirectoryProvider:
    """Base class. Subclasses override what they support and declare it in capabilities()."""

    type_key = ''
    display_name = ''

    def __init__(self, integration, demo=False):
        # integration: an object with .id, .name, .config (dict), .secrets (dict, decrypted)
        self.integration = integration
        self.demo = demo

    # ---- what it can do
    def capabilities(self):
        return set()

    def supports(self, cap):
        return cap in self.capabilities()

    def require(self, cap):
        if not self.supports(cap):
            label = Cap.LABELS.get(cap, cap)
            raise UnsupportedOperation(f'{self.display_name} does not support: {label}.')

    # ---- read
    def test_connection(self):
        raise UnsupportedOperation('No connection test')

    def list_users(self):
        self.require(Cap.LIST_USERS)
        return []

    def list_groups(self):
        self.require(Cap.LIST_GROUPS)
        return []

    def list_ous(self):
        if not (self.supports(Cap.LIST_OUS) or self.supports(Cap.LIST_ADMIN_UNITS)):
            self.require(Cap.LIST_OUS)
        return []

    def group_members(self, group_id):
        """Member emails (or ids) of one group"""
        raise UnsupportedOperation(f'{self.display_name} cannot list group members in this version.')

    # ---- write (each raises unless a subclass implements and declares it)
    def create_user(self, **fields):
        self.require(Cap.CREATE_USER)
        raise UnsupportedOperation('Not implemented')

    def update_user(self, user_id, **fields):
        self.require(Cap.UPDATE_USER)
        raise UnsupportedOperation('Not implemented')

    def delete_user(self, user_id):
        self.require(Cap.DELETE_USER)
        raise UnsupportedOperation('Not implemented')

    def set_password(self, user_id, password):
        self.require(Cap.SET_PASSWORD)
        raise UnsupportedOperation('Not implemented')

    def create_group(self, **fields):
        self.require(Cap.CREATE_GROUP)
        raise UnsupportedOperation('Not implemented')

    def update_group(self, group_id, **fields):
        self.require(Cap.UPDATE_GROUP)
        raise UnsupportedOperation('Not implemented')

    def delete_group(self, group_id):
        self.require(Cap.DELETE_GROUP)
        raise UnsupportedOperation('Not implemented')

    def delete_ou(self, ou_id):
        self.require(Cap.DELETE_OU)
        raise UnsupportedOperation('Not implemented')

    # ---- the raw connector, for the sync engine (Google / AD only)
    def connector(self):
        raise UnsupportedOperation(f'{self.display_name} has no sync connector')
