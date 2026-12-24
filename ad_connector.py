"""
ad_connector.py
===============
Active Directory LDAP connector.
Handles all AD operations: read users/groups, create, update, delete.
"""

from ldap3 import Server, Connection, ALL, MODIFY_REPLACE, MODIFY_ADD, MODIFY_DELETE, SUBTREE, LEVEL, BASE
from ldap3.utils.conv import escape_filter_chars
from config import AD_CONFIG
import os
import secrets
import string
import re
import time



def friendly_ad_error(raw):
    """
    Turns a raw LDAP result (or message) from Active Directory into a plain reason an admin can act on.
    Always keeps the raw text at the end in brackets, so nothing is hidden from the admin.
    """
    text = str(raw)
    low = text.lower()
    if '0000052d' in low or ('constraint' in low and 'unicodepwd' in low) or 'password' in low and ('complex' in low or 'policy' in low or 'history' in low):
        why = ("The password does not meet the Active Directory password policy "
               "(usually minimum length, complexity, or password history). Try a longer one with upper and lower case letters, a number and a symbol")
    elif ('eof occurred' in low or 'socket sending' in low or 'socket receiving' in low or 'session terminated' in low
          or 'connection reset' in low or 'broken pipe' in low or 'connection aborted' in low):
        why = ("The connection to Active Directory was closed by the domain controller (this happens after it sits idle). "
               "Try again; a new connection is made automatically")
    elif 'certificate verify failed' in low or 'certificate_verify_failed' in low:
        why = ("The domain controller's LDAPS certificate could not be verified. Point the CA certificate setting at the "
               "certificate of the authority that issued it, or check the server name matches the certificate")
    elif 'wrong version number' in low or 'handshake' in low or 'unsupported protocol' in low:
        why = ("A secure (LDAPS) connection could not be set up. Check the domain controller has a certificate for LDAPS "
               "and that port 636 is open")
    elif 'unwilling' in low or 'secure connection' in low:
        why = "Active Directory only allows setting passwords over a secure (LDAPS) connection, and this connection is not secure"
    elif 'insufficient' in low or 'access' in low and 'denied' in low or '00002098' in low:
        why = "The sync account does not have permission to do this in Active Directory"
    elif 'alreadyexists' in low or 'already exists' in low or '00002071' in low:
        why = "That name already exists in Active Directory"
    elif 'nosuchobject' in low or 'no such object' in low:
        why = "Active Directory could not find the organizational unit it needs"
    elif 'not found' in low:
        why = "Active Directory could not find it"
    elif 'timed out' in low or 'timeout' in low or 'socket' in low or 'connect' in low or 'unavailable' in low:
        why = "Active Directory could not be reached"
    else:
        why = "Active Directory refused the request"
    return f"{why}. [{text[:300]}]"

# userAccountControl for an enabled account, and for one whose password never expires
UAC_NORMAL_ACCOUNT = 0x0200
UAC_DONT_EXPIRE_PASSWORD = 0x10000
UAC_NEW_USER = UAC_NORMAL_ACCOUNT | UAC_DONT_EXPIRE_PASSWORD     # 66048

class ADConnector:
    """Active Directory LDAP connector"""
    
    @property
    def cfg(self):
        """This connection's settings. None given means the saved default (config.AD_CONFIG, read live)."""
        own = self.__dict__.get('_cfg')
        return AD_CONFIG if own is None else own

    @cfg.setter
    def cfg(self, value):
        self.__dict__['_cfg'] = value

    def __init__(self, cfg=None):
        # cfg: one integration's settings. None means the settings saved by
        # setup_secrets.py (the default "Active Directory" integration).
        self.cfg = None if cfg is None else dict(cfg)
        self.conn = None
        self._connect()
    
    def _tls(self):
        """
        Certificate checking for LDAPS. Integrations added on the Integrations page
        check the domain controller's certificate by default. The default integration
        checks it once `setup_secrets.py --live` has turned it on (ad_tls_validate,
        optionally with ad_tls_ca_file, your domain's CA certificate). Installs made
        before that setting existed keep working unchecked, and the Integrations page
        shows a warning until it is turned on.
        """
        import ssl
        from ldap3 import Tls
        ca_file = self.cfg.get('tls_ca_file') or None
        if self.cfg.get('tls_validate') or ca_file:
            if ca_file and not os.path.isfile(ca_file):
                raise Exception(f"The CA certificate file for checking the domain controller's certificate was not found: {ca_file}")
            return Tls(validate=ssl.CERT_REQUIRED, version=ssl.PROTOCOL_TLS_CLIENT, ca_certs_file=ca_file)
        # Not checked (an older install that has not turned it on). Said plainly, not left to ldap3's default.
        return Tls(validate=ssl.CERT_NONE, version=ssl.PROTOCOL_TLS_CLIENT)

    def _connect(self):
        """Connect to Active Directory over LDAPS"""
        try:
            server = Server(
                self.cfg['server'],
                port=int(self.cfg.get('port') or 636),
                use_ssl=True,
                tls=self._tls(),
                get_info=ALL,
                connect_timeout=10  # fail fast if the DC is unreachable, rather than hanging forever
            )
            
            self.conn = Connection(
                server,
                user=self.cfg['bind_dn'],
                password=self.cfg['bind_password'],
                auto_bind=True,
                # Without this, a search/add/modify call has NO timeout
                # at all - if the connection ever stalls (network blip,
                # idle disconnect, anything), it can hang indefinitely
                # with zero indication of what's wrong. This makes any
                # stuck operation fail with a clear error after 15s
                # instead of leaving the sync spinner stuck forever.
                receive_timeout=15
            )
            
            print(f"[OK] Connected to Active Directory: {self.cfg['server']}")
            self._last_used = time.monotonic()
        except Exception as e:
            raise Exception(f"Failed to connect to Active Directory: {e}")

    # A domain controller closes connections that sit idle (MaxConnIdleTime, 15 minutes by
    # default) and the server may restart. A connection kept for reuse is checked before it
    # is handed out again after a pause, and replaced if it no longer answers.
    IDLE_CHECK_SECONDS = 60

    def ensure_alive(self):
        """Reconnect if the connection was closed or no longer answers. Call before reusing a kept connector."""
        now = time.monotonic()
        conn = self.conn
        closed = conn is None or getattr(conn, 'closed', True)
        if not closed and now - getattr(self, '_last_used', 0) < self.IDLE_CHECK_SECONDS:
            self._last_used = now
            return self
        alive = False
        if not closed:
            try:
                # The cheapest read there is: the base DN itself, no attributes
                alive = bool(conn.search(self.cfg['base_dn'], '(objectClass=*)', search_scope=BASE, attributes=['1.1']))
            except Exception:
                alive = False
        if not alive:
            try:
                if conn is not None:
                    conn.unbind()
            except Exception:
                pass
            self.conn = None
            self._connect()
        self._last_used = time.monotonic()
        return self
    
    @staticmethod
    def sanitize_samaccountname(raw, max_len=20):
        """Make a string safe for AD sAMAccountName (<=20 chars, no special chars)"""
        cleaned = re.sub(r'[^A-Za-z0-9._-]', '', raw)
        return cleaned[:max_len]
    
    @staticmethod
    def generate_temp_password(length=16):
        """Generate a cryptographically-secure temporary password"""
        alphabet = string.ascii_letters + string.digits + "!@#$%^&*()-_=+"
        pwd = [
            secrets.choice(string.ascii_uppercase),
            secrets.choice(string.ascii_lowercase),
            secrets.choice(string.digits),
            secrets.choice("!@#$%^&*()-_=+"),
        ]
        pwd += [secrets.choice(alphabet) for _ in range(length - len(pwd))]
        secrets.SystemRandom().shuffle(pwd)
        return ''.join(pwd)
    
    def _find_user_dn(self, email, retries=4, retry_delay=0.5):
        """
        Search for a user by email (falling back to userPrincipalName),
        retrying briefly if not found. A user created moments ago in
        this same sync run isn't always instantly visible to a fresh
        LDAP search on every AD setup - a short consistency/indexing lag
        between "object created" and "object searchable" is a known,
        normal AD behavior, not a bug on our end. Without retrying,
        that lag looks identical to "this user doesn't exist," which is
        exactly what was causing group-membership adds to fail right
        after creating the user in the same sync pass.
        Returns the user's DN, or None if still not found after retrying.
        """
        # The address is escaped so that characters with a meaning in an LDAP
        # filter, such as * ( ) and \, can never change what is being searched for.
        safe = escape_filter_chars(email or '')
        for attempt in range(retries):
            self.conn.search(
                self.cfg['base_dn'],
                f'(|(mail={safe})(userPrincipalName={safe}))',
                search_scope=SUBTREE,
                attributes=['distinguishedName']
            )
            if self.conn.entries:
                return self.conn.entries[0].entry_dn
            if attempt < retries - 1:
                time.sleep(retry_delay)
        return None
    
    def has_user(self, email):
        """True if an account with this email (or user principal name) exists under the base DN. One look, no retries."""
        return self._find_user_dn(email, retries=1) is not None

    # Built-in groups whose members administer the domain or its computers
    PROTECTED_GROUPS = {
        'domain admins', 'enterprise admins', 'schema admins', 'administrators', 'account operators',
        'backup operators', 'server operators', 'print operators', 'group policy creator owners', 'dnsadmins',
        'key admins', 'enterprise key admins', 'domain controllers', 'read-only domain controllers',
        'enterprise read-only domain controllers', 'cert publishers', 'replicator',
    }

    @classmethod
    def is_protected_name(cls, name):
        """A built-in admin group's name, however it is spaced or capitalized ("Domain Admins", "DomainAdmins")"""
        squash = re.sub(r'[\s_-]+', '', str(name or '')).lower()
        return bool(squash) and squash in {g.replace(' ', '') for g in cls.PROTECTED_GROUPS}

    @staticmethod
    def _cn(dn):
        first = str(dn or '').split(',', 1)[0]
        return first.split('=', 1)[1].strip() if '=' in first else ''

    @staticmethod
    def _first(attrs, name):
        value = attrs.get(name)
        if isinstance(value, (list, tuple)):
            value = value[0] if value else ''
        return '' if value is None else str(value)

    def _checked_search(self, flt, attributes):
        """
        Entries under the base DN, or an exception saying why AD did not answer (a base
        DN that does not exist, a service account that may not read, a dropped link).
        An unanswered search must never look like "no such account": the administrator
        checks would then let a change through.
        """
        from ldap3 import SUBTREE
        self.ensure_alive()
        self.conn.search(self.cfg['base_dn'], flt, search_scope=SUBTREE, attributes=attributes)
        result = getattr(self.conn, 'result', None) or {}
        outcome = result.get('description')
        if outcome != 'success':
            if outcome == 'noSuchObject':
                raise Exception(f"the base DN {self.cfg['base_dn']} was not found in Active Directory; check the base DN in the AD settings")
            if outcome == 'insufficientAccessRights':
                raise Exception('the service account is not allowed to search Active Directory')
            detail = str(result.get('message') or '').strip()
            raise Exception(f"Active Directory did not answer the search ({outcome or 'no answer'}{': ' + detail[:120] if detail else ''})")
        return list(self.conn.entries)

    # Why AD protects something, written to follow its name in a sentence
    NAME_REASON = 'is, or is named like, a built-in Active Directory administrator group'

    def protected_user_reason(self, email):
        """
        Why AD treats this account as an administrator ("is in the Active Directory
        group Domain Admins"), or None: no such account under the base DN, or an
        ordinary one. Raises if AD cannot be searched, so a caller fails closed.
        """
        safe = escape_filter_chars(email or '')
        for entry in self._checked_search(f'(|(mail={safe})(userPrincipalName={safe}))', ['adminCount', 'memberOf']):
            why = self._user_reason(entry.entry_attributes_as_dict)
            if why:
                return why
        return None

    @classmethod
    def _user_reason(cls, attrs):
        """Why AD treats an account as an administrator, from its attributes, or None"""
        groups = [cls._cn(g) for g in attrs.get('memberOf') or [] if cls.is_protected_name(cls._cn(g))]
        if groups:
            return f'is in the Active Directory group {groups[0]}'
        if cls._first(attrs, 'adminCount') == '1':
            return ('is marked by Active Directory as an administrator account '
                    '(adminCount=1: it is, or was, in an administrator group, perhaps through another group)')
        return None

    def protected_user_reason_of(self, user):
        """For a user from get_all_users: why a sync must not delete it, or None"""
        return user.get('protected') or None

    def is_protected_user(self, email):
        """True for an administrator account (see protected_user_reason). Raises if AD cannot be read."""
        return bool(self.protected_user_reason(email))

    @classmethod
    def _group_reason(cls, sam_name, attrs):
        """Why AD protects a group, from its attributes, or None"""
        if cls.is_protected_name(sam_name) or cls.is_protected_name(cls._first(attrs, 'cn')):
            return cls.NAME_REASON
        if cls._first(attrs, 'isCriticalSystemObject').upper() == 'TRUE':
            return 'is a critical Active Directory system object'
        if cls._first(attrs, 'adminCount') == '1':
            return ('is marked by Active Directory as protected '
                    '(adminCount=1: it is, or was, inside an administrator group)')
        return None

    def protected_group_reason(self, sam_name):
        """Why AD protects this group (a built-in admin group, adminCount=1, a critical system object), or None. Raises if AD cannot be read."""
        if self.is_protected_name(sam_name):
            return self.NAME_REASON
        for entry in self._checked_search(f'(sAMAccountName={escape_filter_chars(sam_name or "")})',
                                          ['adminCount', 'isCriticalSystemObject', 'cn']):
            why = self._group_reason(sam_name, entry.entry_attributes_as_dict)
            if why:
                return why
        return None

    def is_protected_group(self, sam_name):
        return bool(self.protected_group_reason(sam_name))

    def protected_reason_of(self, group):
        """For a group from get_all_groups: why a sync must leave it alone, or None"""
        return group.get('protected') or (self.NAME_REASON if self.is_protected_name(group.get('samAccountName')) else None)

    def _escape_dn_value(self, value):
        """
        Escape a value for safe use inside a raw DN string (e.g. as an
        'OU=' component). GWS OU names are dynamic data pulled from the
        directory, not something typed in by hand, so a name containing
        a comma or other DN-special character must not be allowed to
        break the DN structure. Per RFC 4514.
        """
        value = value.replace('\\', '\\\\')
        for char in [',', '+', '"', '<', '>', ';', '=']:
            value = value.replace(char, '\\' + char)
        value = value.strip()
        if value.startswith('#'):
            value = '\\' + value
        return value
    
    def _ensure_ou_exists(self, ou_name, base_dn):
        """
        Ensure an OU exists, creating it if needed.
        Returns (ou_dn, error) - error is None on success (OU already
        existed, or was just created). If creation was attempted and
        failed (e.g. insufficient AD permissions), error is a string
        with the LDAP failure detail - the returned ou_dn must NOT be
        used to create child objects under it in that case, since it
        doesn't actually exist.
        """
        ou_dn = f"OU={self._escape_dn_value(ou_name)},{base_dn}"
        
        if not self.conn.search(ou_dn, '(objectClass=organizationalUnit)'):
            # OU doesn't exist, create it. ldap3's add() returns False
            # on a normal LDAP failure (e.g. permission denied) rather
            # than raising - that return value MUST be checked, or a
            # failed creation looks identical to a successful one and
            # every child object placed "inside" it fails with a
            # confusing "no such object" error instead.
            try:
                created = self.conn.add(ou_dn, 'organizationalUnit', {'ou': ou_name})
            except Exception as e:
                created = False
                self._last_ldap_exception = str(e)
            
            if created:
                print(f"[CREATE] OU: {ou_dn}")
            else:
                # "Already exists" here almost always means a benign
                # race, not a real failure: this same OU was needed by
                # an earlier user/group processed moments ago in this
                # same sync run, that call created it successfully, but
                # AD hadn't made it visible to a fresh search yet when
                # THIS call checked - so we tried to create it again and
                # collided with our own earlier success. Treat that as
                # success rather than bailing out.
                result = self.conn.result if isinstance(self.conn.result, dict) else {}
                description = str(result.get('description', '')).lower()
                if 'alreadyexists' in description or 'already exists' in description:
                    print(f"[INFO] OU already exists (created moments ago in this same sync): {ou_dn}")
                else:
                    detail = getattr(self, '_last_ldap_exception', None) or self.conn.result
                    error = f"Could not create OU '{ou_name}' under {base_dn}: {detail}"
                    print(f"[FAILED] {error}")
                    return ou_dn, error
        
        return ou_dn, None
    
    def _ensure_nested_ou_path(self, ou_segments, base_dn):
        """
        Ensure a chain of nested OUs exists under base_dn, creating any
        missing ones along the way.
        Returns (final_dn, error) - error is None on success. Stops at
        the first failure in the chain (a later segment can't be
        created under a parent that doesn't actually exist).
        ou_segments is root-to-leaf order, e.g. ['Operations', 'Staff'] for
        a GWS orgUnitPath of '/Operations/Staff'. An empty list just
        returns base_dn unchanged.
        """
        current_dn = base_dn
        for segment in ou_segments:
            current_dn, error = self._ensure_ou_exists(segment, current_dn)
            if error:
                return current_dn, error
        return current_dn, None
    
    def _users_ou_segments(self, org_unit_path, root_ou_name=''):
        """
        Build the full root-to-leaf OU segment chain mirroring GWS's
        actual hierarchy, including the real root OU name pulled from
        GWS (e.g. "Example Organization") rather than dumping
        everyone under a generic top-level Users OU.
        '/' with root_ou_name set            -> [root_ou_name]
        '/TestOU' with root_ou_name set       -> [root_ou_name, 'TestOU']
        '/' with root_ou_name unavailable     -> [] (falls back to
                                                  placing directly under
                                                  base_dn - old behavior)
        """
        org_unit_path = org_unit_path or '/'
        sub_segments = [s for s in org_unit_path.split('/') if s]
        segments = [root_ou_name] if root_ou_name else []
        segments.extend(sub_segments)
        return segments
    
    def _compute_users_container_dn(self, org_unit_path, root_ou_name=''):
        """
        Pure string computation of the AD DN where a user from this GWS
        orgUnitPath belongs - does NOT touch AD (no search/create calls),
        so it's safe to use for read-only comparisons like the sync
        preview. Must produce the exact same DN as
        _resolve_users_container_dn for the same input.
        """
        dn = self.cfg['base_dn']
        for segment in self._users_ou_segments(org_unit_path, root_ou_name):
            dn = f"OU={self._escape_dn_value(segment)},{dn}"
        return f"OU={self.cfg['users_ou_name']},{dn}"
    
    def _compute_ou_chain(self, org_unit_path, root_ou_name=''):
        """
        Pure computation (no AD calls) of every OU along the path to a
        user's container, in top-down creation order - e.g. for GWS
        orgUnitPath '/Operations/Staff' this returns:
        [
            {'name': 'Operations', 'dn': 'OU=Operations,<base_dn>'},
            {'name': 'Staff', 'dn': 'OU=Staff,OU=Operations,<base_dn>'},
            {'name': 'Users', 'dn': 'OU=Users,OU=Staff,OU=Operations,<base_dn>'},
        ]
        Used by the sync preview to show which OUs don't exist in AD
        yet, without creating anything.
        """
        dn = self.cfg['base_dn']
        chain = []
        for segment in self._users_ou_segments(org_unit_path, root_ou_name):
            dn = f"OU={self._escape_dn_value(segment)},{dn}"
            chain.append({'name': segment, 'dn': dn})
        dn = f"OU={self.cfg['users_ou_name']},{dn}"
        chain.append({'name': self.cfg['users_ou_name'], 'dn': dn})
        return chain
    
    def _resolve_users_container_dn(self, org_unit_path, root_ou_name=''):
        """
        Given a GWS orgUnitPath (e.g. '/', '/Operations', '/Operations/Staff')
        and the GWS root OU's display name, return the AD DN where a
        user from that OU should be created: a 'Users' OU nested one
        level inside a mirrored copy of the GWS OU chain, rooted at an
        OU matching GWS's actual top-level OU name. Creates any missing
        OUs along the way.
        Returns (dn, error) - error is None on success. If any OU along
        the path failed to create, dn should not be used to create a
        user under it.
        """
        segments = self._users_ou_segments(org_unit_path, root_ou_name)
        parent_dn, error = self._ensure_nested_ou_path(segments, self.cfg['base_dn'])
        if error:
            return parent_dn, error
        return self._ensure_ou_exists(self.cfg['users_ou_name'], parent_dn)
    
    PAGE_SIZE = 500
    _PAGED_RESULTS = '1.2.840.113556.1.4.319'

    def _search_all(self, base, flt, attributes, scope=None):
        """
        Every matching entry, page by page. A plain search stops at the domain
        controller's MaxPageSize (1000 by default), which would make a large
        directory look smaller than it is and the sync try to create people who exist.
        """
        from ldap3 import SUBTREE
        entries, cookie = [], None
        while True:
            self.conn.search(base, flt, search_scope=scope or SUBTREE, attributes=attributes,
                             paged_size=self.PAGE_SIZE, paged_cookie=cookie)
            entries.extend(self.conn.entries)
            controls = (getattr(self.conn, 'result', None) or {}).get('controls') or {}
            cookie = ((controls.get(self._PAGED_RESULTS) or {}).get('value') or {}).get('cookie')
            if not cookie:
                return entries

    def get_all_users(self):
        """
        Fetch all users from Active Directory.
        Returns list of user dicts.
        """
        try:
            users = []
            found = self._search_all(
                self.cfg['base_dn'],
                '(&(objectCategory=person)(objectClass=user))',
                ['mail', 'userPrincipalName', 'givenName', 'sn', 'displayName', 'sAMAccountName', 'userAccountControl',
                 'adminCount', 'memberOf']
            )

            for entry in found:
                # Some AD users (especially ones created manually in ADUC)
                # have userPrincipalName set but never had the separate
                # 'mail' attribute filled in. Fall back to UPN so those
                # users are still matched against GWS instead of being
                # treated as "doesn't exist in AD" forever.
                email = str(entry.mail.value) if entry.mail.value else None
                if not email and entry.userPrincipalName.value:
                    email = str(entry.userPrincipalName.value)
                
                if email:
                    users.append({
                        'email': email,
                        'firstName': str(entry.givenName.value or ''),
                        'lastName': str(entry.sn.value or ''),
                        'displayName': str(entry.displayName.value or ''),
                        'samAccountName': str(entry.sAMAccountName.value or ''),
                        'upn': str(entry.userPrincipalName.value or ''),
                        'dn': entry.entry_dn,
                        # ACCOUNTDISABLE is bit 2 of userAccountControl
                        'disabled': bool(int((entry.entry_attributes_as_dict.get('userAccountControl') or [0])[0] or 0) & 2),
                        # Why AD treats it as an administrator, if it does: a sync never deletes it
                        'protected': self._user_reason(entry.entry_attributes_as_dict) or '',
                    })
            
            return users
        except Exception as e:
            raise Exception(f"Failed to fetch users from Active Directory: {e}")
    
    def get_all_groups(self):
        """
        Fetch all groups from Active Directory.
        Returns list of group dicts.
        """
        try:
            groups = []
            found = self._search_all(
                self.cfg['base_dn'],
                '(objectClass=group)',
                ['sAMAccountName', 'description', 'mail', 'member', 'cn', 'adminCount', 'isCriticalSystemObject']
            )

            for entry in found:
                sam = str(entry.sAMAccountName.value or '')
                groups.append({
                    'samAccountName': sam,
                    'description': str(entry.description.value or '') if entry.description else '',
                    'email': str(entry.mail.value or '') if entry.mail else '',
                    'members': [str(m) for m in entry.member.values] if entry.member else [],
                    'dn': entry.entry_dn,
                    # Why AD protects it, if it does: the sync leaves such a group alone
                    'protected': self._group_reason(sam, entry.entry_attributes_as_dict) or '',
                })
            
            return groups
        except Exception as e:
            raise Exception(f"Failed to fetch groups from Active Directory: {e}")
    
    def get_all_ous(self):
        """
        Fetch the DNs of every organizational unit that currently exists
        under base_dn. Used by the sync preview to determine which OUs
        (if any) would need to be created - read-only, no AD writes.
        Returns a set of DNs, lowercased for case-insensitive comparison.
        """
        try:
            found = self._search_all(self.cfg['base_dn'], '(objectClass=organizationalUnit)', ['distinguishedName'])
            return {entry.entry_dn.strip().lower() for entry in found}
        except Exception as e:
            raise Exception(f"Failed to fetch organizational units from Active Directory: {e}")
    
    def list_ous(self):
        """
        Every organizational unit under base_dn, with the DN's original
        capitalization (get_all_ous returns the same set lowercased).
        Read-only.
        """
        try:
            found = self._search_all(self.cfg['base_dn'], '(objectClass=organizationalUnit)', ['distinguishedName'])
            return [entry.entry_dn.strip() for entry in found]
        except Exception as e:
            raise Exception(f"Failed to list organizational units from Active Directory: {e}")

    def get_ou_children(self, ou_dn):
        """
        DNs (lowercased) of everything directly inside one OU: users,
        groups, computers, child OUs, anything. Used to tell whether an OU
        is empty. Read-only. Raises if AD cannot answer, so a caller never
        mistakes "could not check" for "empty".
        """
        self.conn.search(ou_dn, '(objectClass=*)', search_scope=LEVEL, attributes=['distinguishedName'])
        result = self.conn.result if isinstance(self.conn.result, dict) else {}
        if result.get('description') not in ('success', 'noSuchObject'):
            raise Exception(f"Could not list the contents of {ou_dn}: {result}")
        return [entry.entry_dn.strip().lower() for entry in self.conn.entries]

    def delete_ou(self, ou_dn):
        """
        Delete ONE organizational unit. Never recursive: this sends a plain
        LDAP delete (no tree-delete control), so AD itself refuses with
        notAllowedOnNonLeaf if anything is still inside. Also refuses
        anything that is not strictly inside base_dn.
        Returns (success, error_message)
        """
        try:
            base = self.cfg['base_dn'].strip().lower()
            low = ou_dn.strip().lower()
            if low == base or not low.endswith(',' + base):
                return False, "Refusing to delete an OU that is not inside the base DN"
            if not self.conn.delete(ou_dn):
                return False, f"Failed to delete OU: {self.conn.result}"
            print(f"[DELETE] OU: {ou_dn}")
            return True, None
        except Exception as e:
            return False, str(e)

    def create_user(self, email, first_name, last_name, full_name=None, org_unit_path='/', root_ou_name='', password=None):
        """
        Create a new user in Active Directory.
        org_unit_path: the user's GWS orgUnitPath (e.g. '/', '/Operations',
        '/Operations/Staff'). root_ou_name: GWS's actual top-level OU
        display name (e.g. "Example Organization"), fetched via
        gws.get_root_org_unit_name(). The user is placed in a 'Users' OU
        nested one level inside a mirrored copy of GWS's real OU
        hierarchy, rooted at an OU matching that top-level name. Any
        missing OUs along the way are created automatically.
        password: if given (dashboard), that password is set; if not (sync), a random one is set
        and returned. Either way the person is NOT forced to change it at next logon, and the
        account is marked 'Password never expires' (UAC_NEW_USER).
        If anything fails after the account object exists, the half-made account is deleted
        again, so a failed create never leaves a partial user behind.
        Returns (success, temp_password, error_message)
        """
        created_dn = None
        try:
            sam_name = self.sanitize_samaccountname(email.split('@')[0])
            users_ou, ou_error = self._resolve_users_container_dn(org_unit_path, root_ou_name)
            if ou_error:
                # Don't attempt to create the user under an OU that
                # doesn't actually exist - that would just fail with a
                # confusing "no such object" error instead of the real
                # reason (usually an AD permissions issue)
                return False, None, friendly_ad_error(f"Could not prepare target OU for user: {ou_error}")
            user_dn = f"CN={full_name or sam_name},{users_ou}"
            
            # Create with only the bare minimum - matching your working
            # `New-ADUser -Name X -Path Y` test as closely as possible.
            # Every other field gets set afterward via its own separate
            # modify() call, so if something is still blocked, the error
            # will name exactly which attribute - instead of one opaque
            # failure covering everything bundled into a single create.
            user_attrs = {
                'sAMAccountName': sam_name,
            }
            
            if not self.conn.add(user_dn, ['top', 'person', 'organizationalPerson', 'user'], user_attrs):
                return False, None, friendly_ad_error(f"Failed to create base user object: {self.conn.result}")
            created_dn = user_dn
            
            if not self.conn.modify(user_dn, {'userPrincipalName': [(MODIFY_REPLACE, [email])]}):
                return self._abort_create(created_dn, f"Failed to set userPrincipalName: {self.conn.result}")
            
            if not self.conn.modify(user_dn, {
                'givenName': [(MODIFY_REPLACE, [first_name])],
                'sn': [(MODIFY_REPLACE, [last_name])],
                'displayName': [(MODIFY_REPLACE, [full_name or f"{first_name} {last_name}"])],
            }):
                return self._abort_create(created_dn, f"Failed to set name fields: {self.conn.result}")
            
            if not self.conn.modify(user_dn, {'mail': [(MODIFY_REPLACE, [email])]}):
                return self._abort_create(created_dn, f"Failed to set mail: {self.conn.result}")
            
            # Generate temp password
            temp_password = password or self.generate_temp_password()
            
            # Set password (requires LDAPS)
            pwd_value = f'"{temp_password}"'.encode('utf-16-le')
            if not self.conn.modify(user_dn, {'unicodePwd': [(MODIFY_REPLACE, [pwd_value])]}):
                return self._abort_create(created_dn, f"Failed to set password: {self.conn.result}")
            
            # Enable the account, then mark its password as never expiring. pwdLastSet is never written:
            # setting the password above already stamped it with the current time, so nobody has to
            # change it at next logon. (Writing -1 there, or 0 to force a change, needs rights a
            # delegated account usually lacks.)
            if not self.conn.modify(user_dn, {'userAccountControl': [(MODIFY_REPLACE, [str(UAC_NORMAL_ACCOUNT)])]}):
                return self._abort_create(created_dn, f"Failed to enable account: {self.conn.result}")
            if not self.conn.modify(user_dn, {'userAccountControl': [(MODIFY_REPLACE, [str(UAC_NEW_USER)])]}):
                raw = f"Failed to set 'Password never expires': {self.conn.result}"
                reason = None
                if 'insufficient' in raw.lower():
                    reason = ("The sync account may not turn on 'Password never expires'. Active Directory needs the "
                              "'Unexpire Password' right for that, granted on the domain itself (see Test connection on "
                              f"the Integrations page). [{raw[:300]}]")
                return self._abort_create(created_dn, raw, reason)
            
            print(f"[CREATE] User: {email}")
            return True, temp_password, None
        except Exception as e:
            if created_dn:
                return self._abort_create(created_dn, str(e))
            return False, None, friendly_ad_error(e)

    def _abort_create(self, dn, what, reason=None):
        """Deletes a half-made account and reports why it failed (and whether the clean-up worked)"""
        reason = reason or friendly_ad_error(what)
        try:
            if self.conn.delete(dn):
                return False, None, reason
            return False, None, reason + f" The partly created account could not be removed ({self.conn.result}); delete {dn} by hand."
        except Exception as e:
            return False, None, reason + f" The partly created account could not be removed ({e}); delete {dn} by hand."
    
    def update_user(self, email, updates):
        """
        Update an existing user in Active Directory.
        updates: dict with fields to update (firstName, lastName, displayName, password, etc.)
        """
        try:
            # Find the user by email - falls back to userPrincipalName,
            # and retries briefly to ride out AD consistency lag if this
            # user was just created moments ago in the same sync run
            user_dn = self._find_user_dn(email)
            
            if not user_dn:
                return False, f"User {email} not found"
            changes = {}
            
            if 'firstName' in updates:
                changes['givenName'] = [(MODIFY_REPLACE, [updates['firstName']])]
            if 'lastName' in updates:
                changes['sn'] = [(MODIFY_REPLACE, [updates['lastName']])]
            if 'displayName' in updates:
                changes['displayName'] = [(MODIFY_REPLACE, [updates['displayName']])]
            
            # Handle password change (requires LDAPS/SSL)
            if 'password' in updates and updates['password']:
                pwd_value = f'\"{updates["password"]}\"'.encode('utf-16-le')
                changes['unicodePwd'] = [(MODIFY_REPLACE, [pwd_value])]
            
            if changes:
                if not self.conn.modify(user_dn, changes):
                    return False, f"Failed to update user: {self.conn.result}"
                if 'unicodePwd' in changes:
                    print(f"[UPDATE] User {email}: password changed")
                else:
                    print(f"[UPDATE] User: {email}")
            
            return True, None
        except Exception as e:
            return False, str(e)
    
    def move_user(self, current_dn, new_parent_dn):
        """
        Move a user to a different parent OU (their CN/RDN stays the
        same, only the container changes). Used to keep a user's AD
        location in sync when their GWS OU changes.
        Returns (success, error_message)
        """
        try:
            # The RDN is everything before the first comma, e.g. "CN=John Doe"
            rdn = current_dn.split(',', 1)[0]
            if not self.conn.modify_dn(current_dn, rdn, new_superior=new_parent_dn):
                return False, f"Failed to move user: {self.conn.result}"
            return True, None
        except Exception as e:
            return False, str(e)
    
    def delete_user(self, email):
        """
        Delete a user from Active Directory. Refused when the address belongs to more
        than one account (AD does not keep mail unique): deleting "the first match"
        could remove an account nobody meant, an administrator's included.
        """
        try:
            user_dn = self._find_user_dn(email)
            
            if not user_dn:
                return False, f"User {email} not found"
            safe = escape_filter_chars(email or '')
            matches = self._checked_search(f'(|(mail={safe})(userPrincipalName={safe}))', ['distinguishedName'])
            if len(matches) > 1:
                return False, (f"{email} belongs to {len(matches)} Active Directory accounts, so none was deleted. "
                               "Delete the right one in Active Directory itself.")
            
            if not self.conn.delete(user_dn):
                return False, f"Failed to delete user: {self.conn.result}"
            
            print(f"[DELETE] User: {email}")
            return True, None
        except Exception as e:
            return False, str(e)
    
    def create_group(self, name, description=''):
        """
        Create a new group in Active Directory.
        """
        try:
            sam_name = self.sanitize_samaccountname(name.replace(' ', ''))
            groups_ou, ou_error = self._ensure_ou_exists(
                self.cfg['groups_ou_name'],
                self.cfg['base_dn']
            )
            if ou_error:
                return False, friendly_ad_error(f"Could not prepare Groups OU: {ou_error}")
            group_dn = f"CN={sam_name},{groups_ou}"
            
            group_attrs = {
                'sAMAccountName': sam_name,
                'groupType': -2147483646,  # global, security-enabled
                'description': description or ' ',
            }
            
            if not self.conn.add(group_dn, ['top', 'group'], group_attrs):
                return False, friendly_ad_error(f"Failed to create group: {self.conn.result}")
            
            print(f"[CREATE] Group: {sam_name}")
            return True, None
        except Exception as e:
            return False, str(e)
    
    def update_group(self, sam_name, updates):
        """
        Update an existing group in Active Directory.
        """
        try:
            # Find group by sAMAccountName
            self.conn.search(
                self.cfg['base_dn'],
                f'(sAMAccountName={escape_filter_chars(sam_name)})',
                search_scope=SUBTREE,
                attributes=['distinguishedName']
            )
            
            if not self.conn.entries:
                return False, f"Group {sam_name} not found"
            
            group_dn = self.conn.entries[0].entry_dn
            changes = {}
            
            if 'description' in updates:
                changes['description'] = [(MODIFY_REPLACE, [updates['description']])]
            
            if changes:
                if not self.conn.modify(group_dn, changes):
                    return False, f"Failed to update group: {self.conn.result}"
                print(f"[UPDATE] Group: {sam_name}")
            
            return True, None
        except Exception as e:
            return False, str(e)
    
    def delete_group(self, sam_name):
        """
        Delete a group from Active Directory.
        """
        try:
            self.conn.search(
                self.cfg['base_dn'],
                f'(sAMAccountName={escape_filter_chars(sam_name)})',
                search_scope=SUBTREE,
                attributes=['distinguishedName']
            )
            
            if not self.conn.entries:
                return False, f"Group {sam_name} not found"
            
            group_dn = self.conn.entries[0].entry_dn
            if not self.conn.delete(group_dn):
                return False, f"Failed to delete group: {self.conn.result}"
            
            print(f"[DELETE] Group: {sam_name}")
            return True, None
        except Exception as e:
            return False, str(e)
    
    def add_group_member(self, sam_name, user_email):
        """
        Add a user to a group in Active Directory.
        """
        try:
            # Find group
            self.conn.search(
                self.cfg['base_dn'],
                f'(sAMAccountName={escape_filter_chars(sam_name)})',
                search_scope=SUBTREE,
                attributes=['distinguishedName']
            )
            
            if not self.conn.entries:
                return False, f"Group {sam_name} not found"
            
            group_dn = self.conn.entries[0].entry_dn
            
            # Find user - retries briefly to ride out AD consistency lag
            # if this user was just created moments ago in this same
            # sync run (this was the actual cause of "failed to add
            # member: user not found" right after creating the user)
            user_dn = self._find_user_dn(user_email)
            
            if not user_dn:
                return False, f"User {user_email} not found"
            
            # Add user to group
            if not self.conn.modify(group_dn, {'member': [(MODIFY_ADD, [user_dn])]}):
                return False, f"Failed to add member: {self.conn.result}"
            
            print(f"[UPDATE] Added {user_email} to group {sam_name}")
            return True, None
        except Exception as e:
            return False, str(e)
    
    def remove_group_member(self, sam_name, user_email):
        """
        Remove a user from a group in Active Directory.
        """
        try:
            # Find group
            self.conn.search(
                self.cfg['base_dn'],
                f'(sAMAccountName={escape_filter_chars(sam_name)})',
                search_scope=SUBTREE,
                attributes=['distinguishedName']
            )
            
            if not self.conn.entries:
                return False, f"Group {sam_name} not found"
            
            group_dn = self.conn.entries[0].entry_dn
            
            # Find user
            self.conn.search(
                self.cfg['base_dn'],
                f'(|(mail={escape_filter_chars(user_email)})(userPrincipalName={escape_filter_chars(user_email)}))',
                search_scope=SUBTREE,
                attributes=['distinguishedName']
            )
            
            if not self.conn.entries:
                return False, f"User {user_email} not found"
            
            user_dn = self.conn.entries[0].entry_dn
            
            # Remove user from group
            if not self.conn.modify(group_dn, {'member': [(MODIFY_DELETE, [user_dn])]}):
                return False, f"Failed to remove member: {self.conn.result}"
            
            print(f"[UPDATE] Removed {user_email} from group {sam_name}")
            return True, None
        except Exception as e:
            return False, str(e)


# Thread-local storage - each Flask worker thread gets its own connector
# instance, since ldap3.Connection objects are not safe to share across
# threads under concurrent use.
import threading
_thread_local = threading.local()

def get_ad_connector():
    """Demo mode: the shared sample-data stand-in. Live mode: a real connector for the current thread."""
    import mode
    if mode.is_demo():
        from mock_connectors import get_mock_ad
        return get_mock_ad()
    import config
    # Sign in again when secrets.json.enc was changed (config.reload_if_changed)
    if getattr(_thread_local, 'connector', None) is None or getattr(_thread_local, 'generation', None) != config.GENERATION:
        _thread_local.connector = None
        _thread_local.connector = ADConnector()
        _thread_local.generation = config.GENERATION
        return _thread_local.connector
    return _thread_local.connector.ensure_alive()
