"""
ad_permissions.py
=================
A read-only check of what the Active Directory service account may do under
the base DN, so Test connection can say exactly what is missing before a
create, sync or password change fails halfway.

Nothing is written. Two kinds of evidence are used:

  * What AD itself computes for the signed-in account (exact):
      allowedChildClassesEffective  on the base DN: object types it may create there
      allowedAttributesEffective    on an existing user / group: fields it may change
  * The base DN's permission list (DACL), read with the security descriptor
    control and compared with the account's own SID and group SIDs (tokenGroups).
    Used for rights AD does not compute as above: resetting passwords and deleting.
    A right granted some other way (for example on each object one by one) is
    reported as "could not confirm", never as missing.

check(ad) returns a list of (label, status, detail) with status 'ok',
'missing' or 'unknown'. Details name the exact right to grant.
"""
import struct
import uuid

from ldap3 import BASE, SUBTREE

# Schema GUIDs (the same in every Active Directory forest)
USER_CLASS = uuid.UUID('bf967aba-0de6-11d0-a285-00aa003049e2')
GROUP_CLASS = uuid.UUID('bf967a9c-0de6-11d0-a285-00aa003049e2')
OU_CLASS = uuid.UUID('bf967aa5-0de6-11d0-a285-00aa003049e2')
RESET_PASSWORD = uuid.UUID('00299570-246d-11d0-a768-00aa006e0529')   # extended right "Reset Password"
UNEXPIRE_PASSWORD = uuid.UUID('ccc2dc7d-a6ad-4a7a-8846-c04e3cc53501')  # extended right "Unexpire Password"

# Access mask bits
DS_DELETE_CHILD = 0x00000002
DS_CONTROL_ACCESS = 0x00000100
DELETE = 0x00010000
GENERIC_ALL = 0x10000000

# ACE types and flags
ALLOWED, DENIED, ALLOWED_OBJECT, DENIED_OBJECT = 0x00, 0x01, 0x05, 0x06
CONTAINER_INHERIT = 0x02
INHERIT_ONLY = 0x08

# Members of these can do everything in the domain
ADMIN_SIDS = {'S-1-5-32-544'}           # BUILTIN\Administrators
ADMIN_RIDS = {'512', '519'}             # Domain Admins, Enterprise Admins

USER_FIELDS = ['givenName', 'sn', 'displayName', 'mail', 'userPrincipalName', 'sAMAccountName']
ENABLE_FIELDS = ['userAccountControl']
GROUP_FIELDS = ['member', 'description']


# ---------------------------------------------------------------------------
# Binary helpers
# ---------------------------------------------------------------------------
def sid_to_str(b):
    b = bytes(b)
    if len(b) < 8:
        return ''
    count = b[1]
    auth = int.from_bytes(b[2:8], 'big')
    subs = struct.unpack('<' + 'I' * count, b[8:8 + 4 * count])
    return f'S-{b[0]}-{auth}' + ''.join(f'-{s}' for s in subs)


def parse_dacl(sd):
    """The ACEs of a self-relative security descriptor: dicts with allow, flags, mask, object, inherited_object, sid."""
    sd = bytes(sd or b'')
    if len(sd) < 20:
        return []
    off = struct.unpack_from('<I', sd, 16)[0]
    if not off or off + 8 > len(sd):
        return []
    count = struct.unpack_from('<H', sd, off + 4)[0]
    pos, aces = off + 8, []
    for _ in range(count):
        if pos + 8 > len(sd):
            break
        atype, aflags, asize = struct.unpack_from('<BBH', sd, pos)
        if asize < 8:
            break
        mask = struct.unpack_from('<I', sd, pos + 4)[0]
        p, obj, inh = pos + 8, None, None
        if atype in (ALLOWED_OBJECT, DENIED_OBJECT):
            oflags = struct.unpack_from('<I', sd, p)[0]
            p += 4
            if oflags & 1:
                obj = uuid.UUID(bytes_le=sd[p:p + 16]); p += 16
            if oflags & 2:
                inh = uuid.UUID(bytes_le=sd[p:p + 16]); p += 16
        if atype in (ALLOWED, DENIED, ALLOWED_OBJECT, DENIED_OBJECT):
            aces.append({'allow': atype in (ALLOWED, ALLOWED_OBJECT), 'flags': aflags, 'mask': mask,
                         'object': obj, 'inherited_object': inh, 'sid': sid_to_str(sd[p:pos + asize])})
        pos += asize
    return aces


def _has(mask, right):
    return bool(mask & GENERIC_ALL) or (mask & right) == right


def _matches(ace, sids, right, object_type, descendant_class=None, on_container=False):
    if ace['sid'] not in sids or not _has(ace['mask'], right):
        return False
    if ace['object'] is not None and ace['object'] != object_type:
        return False
    if descendant_class is not None:
        # Reaches the objects below the base: inheritable, for that class or for everything
        return bool(ace['flags'] & CONTAINER_INHERIT) and ace['inherited_object'] in (None, descendant_class)
    if on_container:
        # Applies to the base OU itself (and, if inheritable, to OUs below it)
        return not (ace['flags'] & INHERIT_ONLY) and ace['inherited_object'] in (None, OU_CLASS)
    return False


def granted(aces, sids, right, object_type=None, descendant_class=None, on_container=False):
    """True if an ACE for one of the SIDs allows the right and none denies it."""
    allow = deny = False
    for ace in aces:
        if _matches(ace, sids, right, object_type, descendant_class, on_container):
            if ace['allow']:
                allow = True
            else:
                deny = True
    return allow and not deny


# ---------------------------------------------------------------------------
# Reading
# ---------------------------------------------------------------------------
def _entries(conn, base, flt, attrs, scope=BASE, size=1, controls=None):
    conn.search(base, flt, search_scope=scope, attributes=attrs, size_limit=size, controls=controls)
    return [r for r in (conn.response or []) if r.get('type') == 'searchResEntry']


def _raw(entry, name):
    for k, v in (entry.get('raw_attributes') or {}).items():
        if k.lower() == name.lower():
            return v if isinstance(v, list) else [v]
    return []


def _text(entry, name):
    return [v.decode('utf-8', 'replace') if isinstance(v, (bytes, bytearray)) else str(v) for v in _raw(entry, name)]


def _account_sids(conn, bind, base):
    """The service account's own SID plus every group SID it has (tokenGroups). None if it cannot be read."""
    bind = (bind or '').strip()
    entry = None
    if '=' in bind and ',' in bind:
        found = _entries(conn, bind, '(objectClass=*)', ['objectSid'])
        entry = found[0] if found else None
    else:
        root = base
        try:
            root = conn.server.info.other.get('defaultNamingContext', [base])[0]
        except Exception:
            pass
        from ldap3.utils.conv import escape_filter_chars
        name = bind.split('\\')[-1]
        flt = f'(|(userPrincipalName={escape_filter_chars(bind)})(sAMAccountName={escape_filter_chars(name.split("@")[0])}))'
        found = _entries(conn, root, flt, ['objectSid'], scope=SUBTREE, size=2)
        entry = found[0] if len(found) == 1 else None
    if entry is None:
        return None, None
    dn = entry.get('dn')
    tokens = _entries(conn, dn, '(objectClass=*)', ['tokenGroups'])
    sids = {sid_to_str(v) for v in _raw(entry, 'objectSid')}
    if tokens:
        sids |= {sid_to_str(v) for v in _raw(tokens[0], 'tokenGroups')}
    sids.discard('')
    return (sids or None), dn


def _is_admin(sids):
    return any(s in ADMIN_SIDS or s.rsplit('-', 1)[-1] in ADMIN_RIDS for s in sids)


# ---------------------------------------------------------------------------
# The check
# ---------------------------------------------------------------------------
def check(ad):
    """(label, status, detail) for each thing the app needs to do in AD. Read-only."""
    conn, cfg = ad.conn, ad.cfg
    base = cfg['base_dn']
    out = []

    try:
        sids, me_dn = _account_sids(conn, cfg.get('bind_dn'), base)
    except Exception:
        sids, me_dn = None, None
    admin = bool(sids) and _is_admin(sids)

    # The base DN: what may be created there, and its permission list
    aces, children = [], None
    try:
        from ldap3.protocol.microsoft import security_descriptor_control
        found = _entries(conn, base, '(objectClass=*)', ['allowedChildClassesEffective', 'nTSecurityDescriptor'],
                         controls=security_descriptor_control(sdflags=0x04))
        if found:
            children = {c.lower() for c in _text(found[0], 'allowedChildClassesEffective')}
            sd = _raw(found[0], 'nTSecurityDescriptor')
            aces = parse_dacl(sd[0]) if sd else []
    except Exception:
        pass

    if children is None:
        out.append(('Create users, groups and OUs', 'unknown', 'The base DN could not be read to check this.'))
    else:
        missing = [n for n, c in (('users', 'user'), ('groups', 'group'), ('OUs', 'organizationalunit')) if c not in children]
        out.append(('Create users, groups and OUs', 'missing' if missing else 'ok',
                    f'Cannot create {", ".join(missing)} in the base DN. Grant "Create {", ".join(missing)} objects" '
                    f'on {base}, applied to this object and all descendant objects.' if missing
                    else 'Can create users, groups and OUs in the base DN.'))

    # Fields on an existing user (not the service account itself)
    user_fields = None
    try:
        for e in _entries(conn, base, '(&(objectCategory=person)(objectClass=user))', ['allowedAttributesEffective'],
                          scope=SUBTREE, size=5):
            if me_dn and e.get('dn', '').lower() == me_dn.lower():
                continue
            user_fields = {a.lower() for a in _text(e, 'allowedAttributesEffective')}
            break
    except Exception:
        pass
    for label, fields, hint in (('Edit users', USER_FIELDS, 'names, email and sign-in name'),
                                ('Enable new accounts', ENABLE_FIELDS, None)):
        if user_fields is None:
            out.append((label, 'unknown', 'There is no user under the base DN yet to check against.'))
            continue
        missing = [f for f in fields if f.lower() not in user_fields]
        if missing:
            out.append((label, 'missing', f'Cannot change {", ".join(missing)} on users. Grant "Write" on these properties '
                                          f'(or Full Control) for descendant User objects on {base}.'))
        else:
            out.append((label, 'ok', f'Can change {hint or ", ".join(fields)}.'))

    # Passwords and deleting, from the permission list
    def from_acl(label, ok, how):
        if admin:
            out.append((label, 'ok', 'The service account is in an administrators group, so it can. '
                                     'A limited account delegated on the base DN is safer.'))
        elif not sids or not aces:
            out.append((label, 'unknown', 'The permission list of the base DN could not be read to check this.'))
        elif ok:
            out.append((label, 'ok', f'Can {how}.'))
        else:
            out.append((label, 'missing',
                        f'No permission to {how} was found on {base}. ' + {
                            'Set and reset passwords': 'Grant "Reset password" (Delegate Control: "Reset user passwords and force '
                                                       'password change at next logon") for descendant User objects.',
                        }.get(label, 'Grant "Delete" for descendant User, Group and Organizational Unit objects '
                                     '(or "Delete ... objects" on the base DN), applied to all descendant objects.')))

    can_reset = bool(sids) and granted(aces, sids, DS_CONTROL_ACCESS, RESET_PASSWORD, descendant_class=USER_CLASS)
    from_acl('Set and reset passwords', can_reset, 'set and reset passwords')

    # 'Password never expires' on new accounts: AD checks "Unexpire Password" on the domain object itself
    domain = base
    try:
        domain = conn.server.info.other.get('defaultNamingContext', [base])[0]
    except Exception:
        pass
    dom_aces = (aces or None) if domain.lower() == base.lower() else None    # None: could not be read
    if domain.lower() != base.lower():
        try:
            from ldap3.protocol.microsoft import security_descriptor_control
            found = _entries(conn, domain, '(objectClass=*)', ['nTSecurityDescriptor'],
                             controls=security_descriptor_control(sdflags=0x04))
            sd = _raw(found[0], 'nTSecurityDescriptor') if found else []
            dom_aces = parse_dacl(sd[0]) if sd else None
        except Exception:
            dom_aces = None
    label = 'Set passwords to never expire'
    if admin:
        out.append((label, 'ok', 'The service account is in an administrators group, so it can. '
                                 'A limited account delegated on the base DN is safer.'))
    elif not sids or dom_aces is None:
        out.append((label, 'unknown', f'The permission list of the domain ({domain}) could not be read to check this.'))
    elif granted(dom_aces, sids, DS_CONTROL_ACCESS, UNEXPIRE_PASSWORD, on_container=True):
        out.append((label, 'ok', "Can mark new accounts 'Password never expires'."))
    else:
        out.append((label, 'missing', f"New accounts are marked 'Password never expires', which needs the "
                                      f'"Unexpire Password" right on the domain object {domain} itself (not only on the '
                                      f'base DN). Grant it there to the service account, for this object only.'))

    def can_delete(cls):
        return bool(sids) and (granted(aces, sids, DELETE, descendant_class=cls)
                               or granted(aces, sids, DS_DELETE_CHILD, cls, on_container=True))
    cannot = [n for n, c in (('users', USER_CLASS), ('groups', GROUP_CLASS), ('empty OUs', OU_CLASS)) if not can_delete(c)]
    from_acl('Delete users, groups and empty OUs', not cannot,
             'delete ' + (', '.join(cannot) if cannot else 'users, groups and empty OUs'))

    # Group members and descriptions
    try:
        groups = [e for e in _entries(conn, base, '(objectClass=group)', ['allowedAttributesEffective'], scope=SUBTREE, size=1)]
    except Exception:
        groups = []
    if not groups:
        out.append(('Change group members', 'unknown', 'There is no group under the base DN yet to check against.'))
    else:
        have = {a.lower() for a in _text(groups[0], 'allowedAttributesEffective')}
        missing = [f for f in GROUP_FIELDS if f.lower() not in have]
        out.append(('Change group members', 'missing' if missing else 'ok',
                    f'Cannot change {", ".join(missing)} on groups. Grant "Write Members" (Delegate Control: "Modify the '
                    f'membership of a group") for descendant Group objects on {base}.' if missing
                    else 'Can change group members and descriptions.'))
    return out


def summary(results):
    """One line for the connection test message."""
    missing = [label for label, status, _ in results if status == 'missing']
    unknown = [label for label, status, _ in results if status == 'unknown']
    if missing:
        return 'The service account is missing rights to: ' + '; '.join(m.lower() for m in missing) + '.'
    if unknown:
        return 'Permissions look right; ' + str(len(unknown)) + ' item(s) could not be checked.'
    return 'The service account has every permission the app needs.'
