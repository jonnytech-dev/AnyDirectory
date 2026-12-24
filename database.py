"""
database.py
===========
SQLite models for accounts, roles, audit logs, sync status, integrations and
sync rules, plus the versioned upgrades that bring an older database (GWS2AD
or earlier AnyDirectory) up to date without losing anything.
"""

from flask_sqlalchemy import SQLAlchemy
from datetime import datetime
from werkzeug.security import generate_password_hash, check_password_hash
import json

import permissions

db = SQLAlchemy()


class Admin(db.Model):
    """Admin user accounts with role-based permissions"""
    __tablename__ = 'admins'
    
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(255), nullable=False)
    email = db.Column(db.String(120), nullable=True)
    
    # What kind of account this is (see permissions.py):
    #   'owner'  exactly one, can never be deleted, deactivated, or demoted
    #   'admin'  super user for users, groups, and sync
    #   'custom' permissions picked for this one account (custom_permissions)
    #   'named'  gets its permissions from a Role (role_id), such as "Help Desk"
    role = db.Column(db.String(20), default='custom', nullable=False)
    role_id = db.Column(db.Integer, db.ForeignKey('roles.id'), nullable=True)
    custom_permissions = db.Column(db.Text, nullable=True)     # JSON list, used when role == 'custom'
    display_name = db.Column(db.String(120), nullable=True)
    created_by = db.Column(db.String(80), nullable=True)
    
    # Wrong-password lockout (see loginlock.py) and past usernames (so a renamed
    # account can take an old name back, but nobody else can)
    login_failed_attempts = db.Column(db.Integer, default=0, nullable=False, server_default=db.text('0'))
    login_locked_until = db.Column(db.DateTime, nullable=True)
    # Raised to end every signed-in session of this account (see auth.py): a new
    # password, a two-step reset or new device, deactivation or reactivation.
    session_epoch = db.Column(db.Integer, default=0, nullable=False, server_default=db.text('0'))
    former_usernames = db.Column(db.Text, nullable=True)           # JSON list
    
    # Admin-only switches. OFF when the account is made; only the Owner can turn them on.
    can_manage_admins = db.Column(db.Boolean, default=False, nullable=False, server_default=db.text('0'))
    can_manage_staff = db.Column(db.Boolean, default=False, nullable=False, server_default=db.text('0'))
    
    is_active = db.Column(db.Boolean, default=True, nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    last_login = db.Column(db.DateTime, nullable=True)
    
    # --- Two-step verification (logic lives in twofa.py) ---
    totp_secret = db.Column(db.Text, nullable=True)            # active secret, stored encrypted
    totp_pending_secret = db.Column(db.Text, nullable=True)    # new secret waiting for its first code
    totp_pending_at = db.Column(db.DateTime, nullable=True)
    totp_enabled = db.Column(db.Boolean, default=False, nullable=False, server_default=db.text('0'))
    totp_last_step = db.Column(db.Integer, nullable=True)      # last code used, so it can't be reused
    recovery_codes = db.Column(db.Text, nullable=True)         # JSON list of keyed hashes, never the codes
    twofa_enrolled_at = db.Column(db.DateTime, nullable=True)
    twofa_failed_attempts = db.Column(db.Integer, default=0, nullable=False, server_default=db.text('0'))
    twofa_locked_until = db.Column(db.DateTime, nullable=True)
    
    @property
    def two_factor_enabled(self):
        """True once the person has finished setting up their authenticator app"""
        return bool(self.totp_enabled and self.totp_secret)
    
    def set_password(self, password):
        """Hash and set password. Every session signed in with the old password ends."""
        self.password_hash = generate_password_hash(password, method='pbkdf2:sha256')
        self.end_sessions()

    def end_sessions(self):
        """Sign this account out everywhere: sessions made before this stop working (auth.get_current_user)"""
        self.session_epoch = (self.session_epoch or 0) + 1
    
    def check_password(self, password):
        """Verify password"""
        return check_password_hash(self.password_hash, password)
    
    named_role = db.relationship('Role', foreign_keys=[role_id])
    
    def assigned_permissions(self):
        """The permissions given to a custom account or by a named role (owners and admins hold all)"""
        if self.role == permissions.CUSTOM:
            raw = self.custom_permissions
        elif self.role == permissions.NAMED and self.named_role:
            raw = self.named_role.permissions
        else:
            return []
        try:
            return json.loads(raw) if raw else []
        except ValueError:
            return []
    
    def has_permission(self, action):
        """Check if this account may do an action (the rules live in permissions.py)"""
        return permissions.has_permission(self, action)
    
    @property
    def role_label(self):
        if self.role == permissions.NAMED:
            return self.named_role.name if self.named_role else 'Role removed'
        return permissions.ROLE_LABELS.get(self.role, self.role)
    
    @property
    def is_locked(self):
        """True while the account is locked for wrong passwords or wrong codes"""
        now = datetime.utcnow()
        return bool((self.login_locked_until and self.login_locked_until > now)
                    or (self.twofa_locked_until and self.twofa_locked_until > now))
    
    @property
    def display(self):
        """The name shown on cards: the display name, or the username if none was set"""
        return self.display_name or self.username
    
    def __repr__(self):
        return f'<Admin {self.username} ({self.role})>'


class Role(db.Model):
    """A named set of permissions (a security group), such as "Help Desk" """
    __tablename__ = 'roles'
    
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(60), unique=True, nullable=False)
    permissions = db.Column(db.Text, nullable=False, default='[]')    # JSON list
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    created_by = db.Column(db.String(80), nullable=True)
    
    def permission_list(self):
        try:
            return permissions.clean(json.loads(self.permissions or '[]'))
        except ValueError:
            return []
    
    def member_count(self):
        return Admin.query.filter_by(role_id=self.id, role=permissions.NAMED).count()

    def summary(self):
        return permissions.summary_of(self.permission_list())
    
    def __repr__(self):
        return f'<Role {self.name}>'


class AuditLog(db.Model):
    """Log of all admin actions for compliance and troubleshooting"""
    __tablename__ = 'audit_logs'
    
    id = db.Column(db.Integer, primary_key=True)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow, nullable=False, index=True)
    admin_username = db.Column(db.String(80), nullable=False, index=True)
    
    # Action type: 'create_user', 'edit_user', 'delete_user', 'create_group', etc.
    action = db.Column(db.String(50), nullable=False, index=True)
    
    # What was modified: 'user:john@example.com', 'group:engineering'
    target = db.Column(db.String(255), nullable=False)
    
    # Status: 'success', 'failed'
    status = db.Column(db.String(20), nullable=False, index=True)
    
    # Details as JSON: what changed, error message, etc.
    details = db.Column(db.Text, nullable=True)
    
    # IP address or hostname of admin making the change
    source = db.Column(db.String(120), nullable=True)

    # Which integration and sync rule the event is about (empty for sign-ins
    # and settings). Added in schema version 2; older rows have neither.
    integration_id = db.Column(db.Integer, nullable=True, index=True)
    rule_id = db.Column(db.Integer, nullable=True)

    # Words that mark a value that must never be stored. Values that are only
    # True/False or a count (for example passwordChanged, codes_left) are kept.
    _SECRET_WORDS = ('password', 'secret', 'token', 'otp', 'totp', 'credential', 'private_key', 'apikey', 'api_key')

    @staticmethod
    def redact(details):
        """
        A copy of details with anything that looks like a secret replaced.
        The app never passes secrets here on purpose; this is a second line of
        defense so a future mistake cannot write one to the database or logs.
        """
        if isinstance(details, dict):
            out = {}
            for k, v in details.items():
                lk = str(k).lower()
                if any(w in lk for w in AuditLog._SECRET_WORDS) and not isinstance(v, (bool, int, float, type(None))):
                    out[k] = '[redacted]'
                else:
                    out[k] = AuditLog.redact(v)
            return out
        if isinstance(details, list):
            return [AuditLog.redact(v) for v in details]
        return details

    @staticmethod
    def log_action(admin_username, action, target, status, details=None, source=None,
                   integration_id=None, rule_id=None):
        """Create an audit log entry (database row + a durable log file)"""
        details = AuditLog.redact(details) if details else details
        # SQLite does not enforce the column lengths, so a huge typed username
        # could otherwise fill the disk. Cut every field to its column's size.
        admin_username = str(admin_username or '')[:80]
        action = str(action or '')[:50]
        target = str(target or '')[:255]
        status = str(status or '')[:20]
        source = str(source)[:120] if source else source
        text = json.dumps(details, default=str) if details else None
        if text and len(text) > 20000:
            details = {'note': 'details too long to keep', 'length': len(text)}
            text = json.dumps(details)
        log = AuditLog(
            admin_username=admin_username,
            action=action,
            target=target,
            status=status,
            details=text,
            source=source,
            integration_id=integration_id,
            rule_id=rule_id,
        )
        db.session.add(log)
        db.session.commit()
        
        # Also write a standalone log file - this covers every CRUD
        # action, login, ignore-list change, etc. in one place, since
        # they all already flow through this method. Sync gets its own
        # separate, more detailed file (see file_logger.write_sync_log)
        # since a sync run's full CRUD log is much longer than what's
        # kept in the 'details' summary here.
        from file_logger import write_action_log
        write_action_log(action, admin_username, target, status, details, source)
    
    def to_dict(self):
        """Convert to dictionary"""
        return {
            'id': self.id,
            'timestamp': self.timestamp.isoformat(),
            'admin': self.admin_username,
            'action': self.action,
            'target': self.target,
            'status': self.status,
            'details': json.loads(self.details) if self.details else None,
            'source': self.source,
            'integration_id': self.integration_id,
            'rule_id': self.rule_id,
        }
    
    def __repr__(self):
        return f'<AuditLog {self.timestamp} {self.action} {self.status}>'



class IgnoredSyncItem(db.Model):
    """Items in AD that should be ignored during sync (not deleted)"""
    __tablename__ = 'ignored_sync_items'
    
    id = db.Column(db.Integer, primary_key=True)
    
    # Type: 'user', 'group' or 'ou' (for 'ou' the identifier is the OU's DN, lowercased)
    item_type = db.Column(db.String(20), nullable=False, index=True)
    
    # Email or name of the item
    item_identifier = db.Column(db.String(255), nullable=False)
    
    # When it was added to ignore list
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    
    # Reason why it's ignored
    reason = db.Column(db.Text, nullable=True)
    
    # Admin who added it
    added_by = db.Column(db.String(80), nullable=True)

    # The sync rule this applies to (schema version 2). Items made before
    # sync rules existed belong to the default rule.
    rule_id = db.Column(db.Integer, nullable=True, index=True)

    @staticmethod
    def _rule(rule_id):
        """None means the default sync rule (how GWS2AD always worked)"""
        return rule_id if rule_id is not None else SyncRule.default_id()

    @staticmethod
    def _find(item_type, item_identifier, rule_id=None):
        return IgnoredSyncItem.query.filter_by(item_type=item_type, item_identifier=item_identifier,
                                               rule_id=IgnoredSyncItem._rule(rule_id))

    @staticmethod
    def add_ignored_item(item_type, item_identifier, reason=None, added_by=None, rule_id=None):
        """Add an item to the ignore list"""
        # Check if already ignored
        existing = IgnoredSyncItem._find(item_type, item_identifier, rule_id).first()
        if existing:
            return existing
        
        item = IgnoredSyncItem(
            item_type=item_type,
            item_identifier=item_identifier,
            reason=reason,
            added_by=added_by,
            rule_id=IgnoredSyncItem._rule(rule_id),
        )
        db.session.add(item)
        db.session.commit()
        return item
    
    NOTE_MAX = 200
    DEFAULT_NOTE = 'Ignored via sync preview'     # older entries carry this text; it says nothing, so it counts as no note

    @staticmethod
    def clean_note(text):
        """A note is one short line. Returns the cleaned text (or None when empty); raises ValueError when too long."""
        text = ' '.join((text or '').split())
        if len(text) > IgnoredSyncItem.NOTE_MAX:
            raise ValueError(f'The note is too long. Use {IgnoredSyncItem.NOTE_MAX} characters or fewer.')
        return text or None

    @staticmethod
    def get_note(item_type, item_identifier, rule_id=None):
        item = IgnoredSyncItem._find(item_type, item_identifier, rule_id).first()
        if not item or item.reason == IgnoredSyncItem.DEFAULT_NOTE:
            return None
        return item.reason or None

    @staticmethod
    def set_note(item_type, item_identifier, note, rule_id=None):
        """Change the note on an item that is already ignored. Returns False if it is not on the list."""
        item = IgnoredSyncItem._find(item_type, item_identifier, rule_id).first()
        if not item:
            return False
        item.reason = IgnoredSyncItem.clean_note(note)
        db.session.commit()
        return True

    @staticmethod
    def remove_ignored_item(item_type, item_identifier, rule_id=None):
        """Remove an item from the ignore list"""
        IgnoredSyncItem._find(item_type, item_identifier, rule_id).delete()
        db.session.commit()
    
    @staticmethod
    def is_ignored(item_type, item_identifier, rule_id=None):
        """Check if an item is in the ignore list"""
        return IgnoredSyncItem._find(item_type, item_identifier, rule_id).first() is not None
    
    @staticmethod
    def get_all_ignored(rule_id=None, all_rules=False):
        """Get ignored items (for one rule, or every rule with all_rules=True)"""
        q = IgnoredSyncItem.query
        if not all_rules:
            q = q.filter_by(rule_id=IgnoredSyncItem._rule(rule_id))
        items = q.order_by(IgnoredSyncItem.created_at.desc(), IgnoredSyncItem.id.desc()).all()
        names = {r.id: r.name for r in SyncRule.query.all()}
        return [{'type': i.item_type, 'identifier': i.item_identifier,
                 'reason': None if i.reason == IgnoredSyncItem.DEFAULT_NOTE else i.reason,
                 'added_by': i.added_by, 'rule_id': i.rule_id, 'rule_name': names.get(i.rule_id, ''),
                 'added_at': i.created_at.isoformat() if i.created_at else None} for i in items]
    
    def __repr__(self):
        return f'<IgnoredSyncItem {self.item_type}:{self.item_identifier}>'




class AppSettings(db.Model):
    """Global application settings"""
    __tablename__ = 'app_settings'
    
    id = db.Column(db.Integer, primary_key=True, default=1)  # Always single row
    
    # Email settings
    send_emails = db.Column(db.Boolean, default=False, nullable=False)
    
    # When settings were last updated
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    
    @staticmethod
    def get_or_create():
        """Get the singleton settings record"""
        settings = AppSettings.query.filter_by(id=1).first()
        if not settings:
            settings = AppSettings(id=1, send_emails=False)
            db.session.add(settings)
            db.session.commit()
        return settings
    
    @staticmethod
    def get_send_emails():
        """Get email sending status"""
        settings = AppSettings.get_or_create()
        return settings.send_emails
    
    @staticmethod
    def set_send_emails(value):
        """Set email sending status"""
        settings = AppSettings.get_or_create()
        settings.send_emails = value
        settings.updated_at = datetime.utcnow()
        db.session.commit()
        return settings
    
    def to_dict(self):
        """Convert to dictionary"""
        return {
            'send_emails': self.send_emails,
            'updated_at': self.updated_at.isoformat()
        }
    
    def __repr__(self):
        return f'<AppSettings send_emails={self.send_emails}>'


class SyncStatus(db.Model):
    """Track last sync time and alignment status between GW and AD"""
    __tablename__ = 'sync_status'
    
    id = db.Column(db.Integer, primary_key=True, default=1)  # Always single row
    
    # Timestamp of last successful sync
    last_sync_time = db.Column(db.DateTime, nullable=True)
    
    # Overall status: 'synced', 'out_of_sync', 'syncing', 'error'
    status = db.Column(db.String(20), default='unknown', nullable=False)
    
    # Last error message if sync failed
    last_error = db.Column(db.Text, nullable=True)
    
    # Summary statistics
    gws_users_count = db.Column(db.Integer, default=0)
    gws_groups_count = db.Column(db.Integer, default=0)
    ad_users_count = db.Column(db.Integer, default=0)
    ad_groups_count = db.Column(db.Integer, default=0)
    
    # List of differences found (JSON array)
    differences = db.Column(db.Text, nullable=True)
    
    @staticmethod
    def get_or_create():
        """Get the singleton SyncStatus record"""
        status = SyncStatus.query.filter_by(id=1).first()
        if not status:
            status = SyncStatus(id=1, status='unknown')
            db.session.add(status)
            db.session.commit()
        return status
    
    @staticmethod
    def update_sync_status(status_str, gws_users, gws_groups, ad_users, ad_groups, error=None, differences=None):
        """Update sync status after a sync run"""
        status = SyncStatus.get_or_create()
        status.status = status_str
        status.last_sync_time = datetime.utcnow() if status_str == 'synced' else status.last_sync_time
        status.gws_users_count = gws_users
        status.gws_groups_count = gws_groups
        status.ad_users_count = ad_users
        status.ad_groups_count = ad_groups
        status.last_error = error
        status.differences = json.dumps(differences) if differences else None
        db.session.commit()
    
    def to_dict(self):
        """Convert to dictionary"""
        return {
            'status': self.status,
            'last_sync_time': self.last_sync_time.isoformat() if self.last_sync_time else None,
            'last_error': self.last_error,
            'gws_users': self.gws_users_count,
            'gws_groups': self.gws_groups_count,
            'ad_users': self.ad_users_count,
            'ad_groups': self.ad_groups_count,
            'differences': json.loads(self.differences) if self.differences else [],
        }
    
    def __repr__(self):
        return f'<SyncStatus {self.status} at {self.last_sync_time}>'


def _add_missing_admin_columns():
    """
    db.create_all() creates missing TABLES but never adds columns to a table
    that already exists. This adds the two-step verification columns to an
    existing admins table (existing rows and passwords are left untouched).
    """
    from sqlalchemy import inspect, text
    wanted = {
        'totp_secret': 'TEXT',
        'totp_pending_secret': 'TEXT',
        'totp_pending_at': 'DATETIME',
        'totp_enabled': 'BOOLEAN NOT NULL DEFAULT 0',
        'totp_last_step': 'INTEGER',
        'recovery_codes': 'TEXT',
        'twofa_enrolled_at': 'DATETIME',
        'twofa_failed_attempts': 'INTEGER NOT NULL DEFAULT 0',
        'twofa_locked_until': 'DATETIME',
        # Roles and permissions
        'role_id': 'INTEGER REFERENCES roles(id)',
        'custom_permissions': 'TEXT',
        'display_name': 'VARCHAR(120)',
        'created_by': 'VARCHAR(80)',
        'can_manage_admins': 'BOOLEAN NOT NULL DEFAULT 0',
        'can_manage_staff': 'BOOLEAN NOT NULL DEFAULT 0',
        # Password lockout and username history
        'login_failed_attempts': 'INTEGER NOT NULL DEFAULT 0',
        'login_locked_until': 'DATETIME',
        'former_usernames': 'TEXT',
        # Ending other sessions
        'session_epoch': 'INTEGER NOT NULL DEFAULT 0',
    }
    existing = {c['name'] for c in inspect(db.engine).get_columns('admins')}
    missing = {name: ddl for name, ddl in wanted.items() if name not in existing}
    if not missing:
        return
    with db.engine.begin() as conn:
        for name, ddl in missing.items():
            conn.execute(text(f'ALTER TABLE admins ADD COLUMN {name} {ddl}'))
    print(f"[OK] Database upgraded for roles and two-step verification ({len(missing)} columns added)")


def _migrate_roles():
    """
    Moves accounts from the old three roles to the new ones, once.
      oldest 'full' account -> Owner (your first account)
      other 'full' accounts -> Admin
      'limited'             -> Custom: add and edit users and groups
      'read_only'           -> Custom: view only
    Nobody gains or loses anything they could do before. Also makes sure the
    database itself refuses a second Owner.
    """
    from sqlalchemy import text
    legacy = Admin.query.filter(Admin.role.in_(['full', 'limited', 'read_only'])).order_by(Admin.id).all()
    if legacy:
        have_owner = Admin.query.filter_by(role=permissions.OWNER).count() > 0
        candidates = [a for a in legacy if a.role == 'full'] or legacy[:1]
        if not have_owner and candidates:
            candidates[0].role = permissions.OWNER
            print(f"[OK] '{candidates[0].username}' is now the Owner account")
        for a in legacy:
            if a.role == permissions.OWNER:
                continue
            if a.role == 'full':
                a.role = permissions.ADMIN
            elif a.role == 'limited':
                a.role = permissions.CUSTOM
                a.custom_permissions = json.dumps(['create_user', 'edit_user', 'create_group', 'edit_group'])
            else:
                a.role = permissions.CUSTOM
                a.custom_permissions = json.dumps([])
        db.session.commit()
        print(f"[OK] Moved {len(legacy)} account(s) to the new roles")
    with db.engine.begin() as conn:
        conn.execute(text("CREATE UNIQUE INDEX IF NOT EXISTS ux_admins_single_owner "
                          "ON admins(role) WHERE role = 'owner'"))


class Integration(db.Model):
    """
    One configured connection to a directory: a Google Workspace tenant, an
    Active Directory domain, a Microsoft Entra tenant or an LDAP server. There
    can be more than one of the same kind. See integrations.py.

    config_source 'legacy' means the settings live in secrets.json.enc (made by
    setup_secrets.py), which is how GWS2AD stored its one Google and one AD.
    'stored' means non-secret settings are in config_json and secrets are in
    secret_blob, encrypted with a key derived from SECRETS_KEY. Secrets are
    never sent back to the browser.
    """
    __tablename__ = 'integrations'

    id = db.Column(db.Integer, primary_key=True)
    provider_type = db.Column(db.String(40), nullable=False, index=True)
    name = db.Column(db.String(80), nullable=False)
    enabled = db.Column(db.Boolean, default=True, nullable=False)
    sync_enabled = db.Column(db.Boolean, default=True, nullable=False)    # may take part in sync rules
    config_source = db.Column(db.String(20), default='stored', nullable=False)
    config_json = db.Column(db.Text, nullable=True)
    secret_blob = db.Column(db.Text, nullable=True)
    last_test_at = db.Column(db.DateTime, nullable=True)
    last_test_ok = db.Column(db.Boolean, nullable=True)
    last_test_message = db.Column(db.String(300), nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    created_by = db.Column(db.String(80), nullable=True)

    @property
    def config(self):
        try:
            return json.loads(self.config_json) if self.config_json else {}
        except ValueError:
            return {}

    def __repr__(self):
        return f'<Integration {self.id} {self.provider_type} {self.name!r}>'


class SyncRule(db.Model):
    """
    A named one-way sync: a source integration (the source of truth) to a
    destination integration. Version 1 supports Google Workspace to Active
    Directory, the sync GWS2AD always ran. Rules never run on their own: a
    person previews them and confirms (schedule 'manual').
    """
    __tablename__ = 'sync_rules'

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(80), nullable=False)
    source_id = db.Column(db.Integer, db.ForeignKey('integrations.id'), nullable=False)
    destination_id = db.Column(db.Integer, db.ForeignKey('integrations.id'), nullable=False)
    direction = db.Column(db.String(20), default='one_way', nullable=False)
    objects = db.Column(db.String(120), default='users,groups,memberships,ous', nullable=False)
    schedule = db.Column(db.String(40), default='manual', nullable=False)
    conflict_policy = db.Column(db.String(40), default='source_wins', nullable=False)
    enabled = db.Column(db.Boolean, default=True, nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    created_by = db.Column(db.String(80), nullable=True)
    last_run_at = db.Column(db.DateTime, nullable=True)
    last_run_status = db.Column(db.String(20), nullable=True)      # success | partial | failed
    last_run_error = db.Column(db.String(300), nullable=True)

    source = db.relationship('Integration', foreign_keys=[source_id])
    destination = db.relationship('Integration', foreign_keys=[destination_id])

    @staticmethod
    def default_id():
        """The rule the old single-sync endpoints and the ignore list use when none is named"""
        first = SyncRule.query.order_by(SyncRule.id).first()
        return first.id if first else 1

    def __repr__(self):
        return f'<SyncRule {self.id} {self.source_id}->{self.destination_id}>'


class SchemaMeta(db.Model):
    """Small key/value table. 'version' is the database layout version (see run_migrations)."""
    __tablename__ = 'schema_meta'
    key = db.Column(db.String(40), primary_key=True)
    value = db.Column(db.Text, nullable=True)


class PasswordResetRequest(db.Model):
    """
    One "I forgot my password" request on the self-service reset page
    (reset_portal.py). It holds only fingerprints: the 6-digit code and the
    one-time token are stored as keyed hashes, never as the codes themselves,
    and a new password is never stored here at all.
    """
    __tablename__ = 'password_reset_requests'

    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(254), nullable=False, index=True)       # as typed, lowercased
    ip = db.Column(db.String(64), nullable=True, index=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False, index=True)

    # Set only when the person may reset (see reset_portal.is_eligible)
    eligible = db.Column(db.Boolean, default=False, nullable=False)
    code_hash = db.Column(db.String(64), nullable=True)
    code_expires_at = db.Column(db.DateTime, nullable=True)
    attempts = db.Column(db.Integer, default=0, nullable=False)          # wrong codes so far

    # Set once the right code has been entered
    verified_at = db.Column(db.DateTime, nullable=True)
    token_hash = db.Column(db.String(64), nullable=True)
    token_expires_at = db.Column(db.DateTime, nullable=True)
    password_attempts = db.Column(db.Integer, default=0, nullable=False)  # refused new passwords so far

    used = db.Column(db.Boolean, default=False, nullable=False)          # finished or burned: cannot be used again


# ---------------------------------------------------------------------------
# Versioned upgrades
# ---------------------------------------------------------------------------
# Version 1: GWS2AD (accounts, roles, two-step, audit log, ignore list, reset requests).
# Version 2: AnyDirectory integrations and sync rules; audit log and ignore list
#            scoped to an integration / rule. Existing data is kept and assigned
#            to the default Google Workspace and Active Directory integrations
#            and the default "Google Workspace to Active Directory" rule.
SCHEMA_VERSION = 2


def _get_version():
    row = db.session.get(SchemaMeta, 'version')
    try:
        return int(row.value) if row else 1
    except (TypeError, ValueError):
        return 1


def _set_version(v):
    row = db.session.get(SchemaMeta, 'version') or SchemaMeta(key='version')
    row.value = str(v)
    db.session.add(row)
    db.session.commit()


def _add_columns(table, wanted):
    from sqlalchemy import inspect, text
    existing = {c['name'] for c in inspect(db.engine).get_columns(table)}
    missing = {name: ddl for name, ddl in wanted.items() if name not in existing}
    if missing:
        with db.engine.begin() as conn:
            for name, ddl in missing.items():
                conn.execute(text(f'ALTER TABLE {table} ADD COLUMN {name} {ddl}'))
    return list(missing)


def _backup_database_file(label):
    """Copy the database file before an upgrade, so it can be put back by hand."""
    import shutil
    try:
        from config import DATABASE_PATH
        if DATABASE_PATH.exists() and DATABASE_PATH.stat().st_size > 0:
            target = DATABASE_PATH.with_name(f'{DATABASE_PATH.name}.{label}.bak')
            if not target.exists():
                shutil.copy2(DATABASE_PATH, target)
                print(f"[OK] Database copied to {target.name} before upgrading")
    except Exception as e:
        print(f"[WARN] Could not copy the database before upgrading: {e}")


def _legacy_names():
    """Readable names for the two default integrations, from the saved settings"""
    from config import SECRETS, DEMO_AD_BASE_DN
    subject = SECRETS.get('gws_subject') or ''
    gws_name = subject.split('@', 1)[1] if '@' in subject else 'example.com'
    base = SECRETS.get('ad_base_dn') or DEMO_AD_BASE_DN
    dcs = [part.split('=', 1)[1] for part in base.split(',') if part.strip().lower().startswith('dc=')]
    ad_name = '.'.join(dcs) if dcs else 'Active Directory'
    return gws_name, ad_name


def _migrate_to_2():
    if Admin.query.count():                 # an existing install, not a brand new database
        _backup_database_file('pre-v2')
    _add_columns('audit_logs', {'integration_id': 'INTEGER', 'rule_id': 'INTEGER'})
    _add_columns('ignored_sync_items', {'rule_id': 'INTEGER'})
    if Integration.query.count() == 0:
        gws_name, ad_name = _legacy_names()
        db.session.add(Integration(id=1, provider_type='google_workspace', name=gws_name,
                                   config_source='legacy', created_by='upgrade'))
        db.session.add(Integration(id=2, provider_type='active_directory', name=ad_name,
                                   config_source='legacy', created_by='upgrade'))
        db.session.flush()
        db.session.add(SyncRule(id=1, name='Google Workspace to Active Directory', source_id=1,
                                destination_id=2, created_by='upgrade'))
        db.session.commit()
        print("[OK] Added the default Google Workspace and Active Directory integrations and sync rule")
    from sqlalchemy import text
    with db.engine.begin() as conn:
        conn.execute(text('UPDATE ignored_sync_items SET rule_id = :r WHERE rule_id IS NULL'),
                     {'r': SyncRule.default_id()})


MIGRATIONS = {2: _migrate_to_2}


def run_migrations():
    """Bring the database up to SCHEMA_VERSION, one numbered step at a time."""
    current = _get_version()
    for version in range(current + 1, SCHEMA_VERSION + 1):
        MIGRATIONS[version]()
        _set_version(version)
        print(f"[OK] Database upgraded to version {version}")
    if current > SCHEMA_VERSION:
        print(f"[WARN] The database is version {current}, newer than this app ({SCHEMA_VERSION}). "
              "Use the newer app, or restore the backup made before the upgrade.")


def init_db(app):
    """Initialize database and create default admin if needed"""
    from config import ADMIN_CONFIG
    
    with app.app_context():
        db.create_all()
        _add_missing_admin_columns()
        _migrate_roles()
        run_migrations()
        
        # Create default admin if none exist
        if Admin.query.count() == 0:
            configured_username = ADMIN_CONFIG.get('username')
            configured_password = ADMIN_CONFIG.get('password')
            
            if not configured_username or not configured_password:
                raise RuntimeError(
                    "No dashboard admin account is configured. Run "
                    "'python setup_secrets.py' first and set an admin "
                    "username/password there before starting the app."
                )
            
            admin = Admin(
                username=configured_username,
                email='admin@local',
                role=permissions.OWNER,
                is_active=True
            )
            admin.set_password(configured_password)
            db.session.add(admin)
            
            status = SyncStatus(id=1, status='unknown')
            db.session.add(status)
            
            db.session.commit()
            print(f"[OK] Database initialized with admin account '{configured_username}'")
        else:
            print("[OK] Database initialized")
