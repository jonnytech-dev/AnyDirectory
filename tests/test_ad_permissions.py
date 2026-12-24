"""
test_ad_permissions.py
======================
Checks ad_permissions.py, the read-only check of what the AD service account may
do, against a stand-in domain controller: it answers the same reads a real one
does (allowedChildClassesEffective, allowedAttributesEffective, tokenGroups and
a binary security descriptor built the way AD stores it).

Run it from the project folder:
    python tests/test_ad_permissions.py
"""
import os
import struct
import sys
import uuid

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import ad_permissions as P

BASE = 'OU=AnyDirectory,DC=corp,DC=example,DC=com'
DOMAIN = 'DC=corp,DC=example,DC=com'
SVC_DN = 'CN=svc_anydirectory,OU=Service Accounts,DC=corp,DC=example,DC=com'
SVC_SID = 'S-1-5-21-1000-2000-3000-1105'
DELEGATES_SID = 'S-1-5-21-1000-2000-3000-1200'          # a group the service account is in
OTHER_SID = 'S-1-5-21-1000-2000-3000-1300'
DOMAIN_ADMINS = 'S-1-5-21-1000-2000-3000-512'
FULL = 0x000F01FF                                       # what "Full Control" is stored as


# ------------------------------------------------------------------ building AD's binary formats
def sid_bytes(s):
    parts = s.split('-')
    rev, auth, subs = int(parts[1]), int(parts[2]), [int(x) for x in parts[3:]]
    return bytes([rev, len(subs)]) + auth.to_bytes(6, 'big') + struct.pack('<' + 'I' * len(subs), *subs)


def ace(sid, mask, allow=True, flags=P.CONTAINER_INHERIT, obj=None, inh=None):
    if obj or inh:
        atype = P.ALLOWED_OBJECT if allow else P.DENIED_OBJECT
        oflags = (1 if obj else 0) | (2 if inh else 0)
        body = struct.pack('<II', mask, oflags) + (obj.bytes_le if obj else b'') + (inh.bytes_le if inh else b'') + sid_bytes(sid)
    else:
        atype = P.ALLOWED if allow else P.DENIED
        body = struct.pack('<I', mask) + sid_bytes(sid)
    return struct.pack('<BBH', atype, flags, 4 + len(body)) + body


def sd(*aces):
    blob = b''.join(aces)
    dacl = struct.pack('<BBHHH', 2, 0, 8 + len(blob), len(aces), 0) + blob
    return struct.pack('<BBHIIII', 1, 0, 0x8004, 0, 0, 0, 20) + dacl


ALL_USER_FIELDS = [b'givenName', b'sn', b'displayName', b'mail', b'userPrincipalName', b'sAMAccountName',
                   b'userAccountControl', b'pwdLastSet', b'description']


def delegated_like_the_wizard(sid=DELEGATES_SID):
    """What Delegate Control's four common tasks plus the OU pass produce on the base OU."""
    return sd(
        ace(sid, 0x1 | P.DS_DELETE_CHILD, flags=P.CONTAINER_INHERIT, obj=P.USER_CLASS),               # create/delete users
        ace(sid, FULL, flags=P.CONTAINER_INHERIT | P.INHERIT_ONLY, inh=P.USER_CLASS),                 # full control of users
        ace(sid, P.DS_CONTROL_ACCESS, flags=P.CONTAINER_INHERIT | P.INHERIT_ONLY, obj=P.RESET_PASSWORD, inh=P.USER_CLASS),
        ace(sid, 0x1 | P.DS_DELETE_CHILD, flags=P.CONTAINER_INHERIT, obj=P.GROUP_CLASS),
        ace(sid, FULL, flags=P.CONTAINER_INHERIT | P.INHERIT_ONLY, inh=P.GROUP_CLASS),
        ace(sid, 0x1 | P.DS_DELETE_CHILD, flags=P.CONTAINER_INHERIT, obj=P.OU_CLASS),
        ace(sid, FULL, flags=P.CONTAINER_INHERIT | P.INHERIT_ONLY, inh=P.OU_CLASS),
        ace(OTHER_SID, FULL),                                                                          # someone else
    )


# ------------------------------------------------------------------ a stand-in domain controller
class FakeDC:
    def __init__(self, sd_blob, children=(b'user', b'group', b'organizationalUnit'), user_fields=ALL_USER_FIELDS,
                 group_fields=(b'member', b'description'), groups_of_svc=(DELEGATES_SID,), users=True, groups=True,
                 domain_sd='default'):
        # The domain object: by default "Unexpire Password" on it for the delegated group, this object only
        self.domain_sd = sd(ace(DELEGATES_SID, P.DS_CONTROL_ACCESS, obj=P.UNEXPIRE_PASSWORD)) if domain_sd == 'default' else domain_sd
        self.sd, self.children, self.user_fields, self.group_fields = sd_blob, list(children), list(user_fields), list(group_fields)
        self.tokens, self.users, self.groups = [sid_bytes(s) for s in groups_of_svc], users, groups
        self.calls, self.response = [], []
        self.server = type('S', (), {'info': type('I', (), {'other': {'defaultNamingContext': ['DC=corp,DC=example,DC=com']}})()})()

    def search(self, base, flt, search_scope=None, attributes=None, size_limit=0, controls=None):
        self.calls.append(('search', base, flt))
        attrs = {a.lower() for a in (attributes or [])}
        r = []
        if 'objectsid' in attrs and (base == SVC_DN or 'svc_anydirectory' in flt):
            r = [{'type': 'searchResEntry', 'dn': SVC_DN, 'raw_attributes': {'objectSid': [sid_bytes(SVC_SID)]}}]
        elif 'tokengroups' in attrs and base == SVC_DN:
            r = [{'type': 'searchResEntry', 'dn': SVC_DN, 'raw_attributes': {'tokenGroups': self.tokens}}]
        elif base == BASE and 'allowedchildclasseseffective' in attrs:
            raw = {'allowedChildClassesEffective': self.children}
            if self.sd is not None:
                raw['nTSecurityDescriptor'] = [self.sd]
            r = [{'type': 'searchResEntry', 'dn': BASE, 'raw_attributes': raw}]
        elif base == DOMAIN and attrs == {'ntsecuritydescriptor'}:
            r = [] if self.domain_sd is None else [{'type': 'searchResEntry', 'dn': DOMAIN,
                                                    'raw_attributes': {'nTSecurityDescriptor': [self.domain_sd]}}]
        elif 'objectcategory=person' in flt.lower() and self.users:
            r = [{'type': 'searchResEntry', 'dn': SVC_DN, 'raw_attributes': {'allowedAttributesEffective': [b'description']}},
                 {'type': 'searchResEntry', 'dn': 'CN=Ana,OU=Users,' + BASE, 'raw_attributes': {'allowedAttributesEffective': self.user_fields}}]
        elif flt == '(objectClass=group)' and self.groups:
            r = [{'type': 'searchResEntry', 'dn': 'CN=Staff,OU=Groups,' + BASE, 'raw_attributes': {'allowedAttributesEffective': self.group_fields}}]
        self.response = r
        return bool(r)

    def __getattr__(self, name):                       # add, modify, delete, modify_dn ... must never be called
        if name in ('add', 'modify', 'delete', 'modify_dn', 'extend'):
            raise AssertionError(f'the permission check tried to call {name}()')
        raise AttributeError(name)


class FakeAD:
    def __init__(self, dc, bind=SVC_DN):
        self.conn, self.cfg = dc, {'base_dn': BASE, 'bind_dn': bind}


def run(dc, bind=SVC_DN):
    return {label: (status, detail) for label, status, detail in P.check(FakeAD(dc, bind))}


# ------------------------------------------------------------------ checks
def t_sids_and_guids_read_back_exactly():
    aces = P.parse_dacl(sd(ace(SVC_SID, P.DS_CONTROL_ACCESS, obj=P.RESET_PASSWORD, inh=P.USER_CLASS), ace(OTHER_SID, FULL, allow=False)))
    assert aces[0]['sid'] == SVC_SID and aces[0]['object'] == P.RESET_PASSWORD and aces[0]['inherited_object'] == P.USER_CLASS
    assert aces[1]['sid'] == OTHER_SID and not aces[1]['allow'] and aces[1]['object'] is None

def t_a_fully_delegated_account_passes_everything():
    r = run(FakeDC(delegated_like_the_wizard()))
    assert all(s == 'ok' for s, _ in r.values()), r
    assert len(r) == 7

def t_the_missing_enable_right_from_the_real_error_is_named():
    fields = [f for f in ALL_USER_FIELDS if f != b'userAccountControl']
    r = run(FakeDC(delegated_like_the_wizard(), user_fields=fields))
    status, detail = r['Enable new accounts']
    assert status == 'missing' and 'userAccountControl' in detail and 'pwdLastSet' not in detail, detail
    assert r['Edit users'][0] == 'ok'

def t_no_reset_password_right_is_reported():
    blob = sd(ace(DELEGATES_SID, FULL & ~P.DS_CONTROL_ACCESS, flags=P.CONTAINER_INHERIT | P.INHERIT_ONLY, inh=P.USER_CLASS))
    status, detail = run(FakeDC(blob))['Set and reset passwords']
    assert status == 'missing' and 'Reset password' in detail, detail

def t_never_expiring_passwords_need_unexpire_password_on_the_domain_object():
    # Full Control of the users below the base DN is not enough: AD checks the domain object itself
    status, detail = run(FakeDC(delegated_like_the_wizard(), domain_sd=sd()))['Set passwords to never expire']
    assert status == 'missing' and 'Unexpire Password' in detail and DOMAIN in detail, detail
    # Granted only to the objects below the domain (inherit-only) does not count either
    blob = sd(ace(DELEGATES_SID, P.DS_CONTROL_ACCESS, flags=P.CONTAINER_INHERIT | P.INHERIT_ONLY, obj=P.UNEXPIRE_PASSWORD))
    assert run(FakeDC(delegated_like_the_wizard(), domain_sd=blob))['Set passwords to never expire'][0] == 'missing'
    assert run(FakeDC(delegated_like_the_wizard()))['Set passwords to never expire'][0] == 'ok'
    assert run(FakeDC(delegated_like_the_wizard(), domain_sd=None))['Set passwords to never expire'][0] == 'unknown'

def t_rights_given_to_someone_else_do_not_count():
    status, _ = run(FakeDC(delegated_like_the_wizard(sid=OTHER_SID)))['Set and reset passwords']
    assert status == 'missing'

def t_a_deny_beats_an_allow():
    blob = sd(
        ace(DELEGATES_SID, FULL, flags=P.CONTAINER_INHERIT | P.INHERIT_ONLY, inh=P.USER_CLASS),
        ace(DELEGATES_SID, P.DS_CONTROL_ACCESS, allow=False, flags=P.CONTAINER_INHERIT | P.INHERIT_ONLY,
            obj=P.RESET_PASSWORD, inh=P.USER_CLASS))
    assert run(FakeDC(blob))['Set and reset passwords'][0] == 'missing'

def t_rights_that_reach_only_one_level_are_not_enough():
    # Not inheritable: applies to the OU itself, never to the users below it
    blob = sd(ace(DELEGATES_SID, FULL, flags=0, inh=None))
    status, _ = run(FakeDC(blob))['Set and reset passwords']
    assert status == 'missing'

def t_missing_create_rights_name_the_object_types():
    status, detail = run(FakeDC(delegated_like_the_wizard(), children=[b'user']))['Create users, groups and OUs']
    assert status == 'missing' and detail.startswith('Cannot create groups, OUs in the base DN'), detail

def t_delete_rights_are_checked_for_each_kind():
    blob = sd(ace(DELEGATES_SID, FULL, flags=P.CONTAINER_INHERIT | P.INHERIT_ONLY, inh=P.USER_CLASS))
    status, detail = run(FakeDC(blob))['Delete users, groups and empty OUs']
    assert status == 'missing' and 'groups' in detail and 'empty OUs' in detail, detail

def t_group_member_rights():
    status, detail = run(FakeDC(delegated_like_the_wizard(), group_fields=[b'description']))['Change group members']
    assert status == 'missing' and 'member' in detail, detail

def t_an_admin_account_passes_with_advice():
    r = run(FakeDC(sd(), groups_of_svc=(DOMAIN_ADMINS,)))
    status, detail = r['Set and reset passwords']
    assert status == 'ok' and 'administrators group' in detail and 'safer' in detail

def t_what_cannot_be_read_is_not_called_missing():
    r = run(FakeDC(None, users=False, groups=False))
    assert r['Edit users'][0] == 'unknown' and r['Change group members'][0] == 'unknown'
    assert r['Set and reset passwords'][0] == 'unknown'

def t_the_service_account_itself_is_not_used_as_the_sample_user():
    # The first person found is the service account (only "description" writable); the check skips it
    assert run(FakeDC(delegated_like_the_wizard()))['Edit users'][0] == 'ok'

def t_a_upn_or_domain_name_sign_in_is_found_too():
    for bind in ('svc_anydirectory@corp.example.com', 'CORP\\svc_anydirectory'):
        assert run(FakeDC(delegated_like_the_wizard()), bind=bind)['Set and reset passwords'][0] == 'ok', bind

def t_the_check_only_reads():
    dc = FakeDC(delegated_like_the_wizard())
    run(dc)
    assert dc.calls and all(c[0] == 'search' for c in dc.calls)

def t_the_summary_line():
    ok = P.check(FakeAD(FakeDC(delegated_like_the_wizard())))
    assert P.summary(ok) == 'The service account has every permission the app needs.'
    bad = P.check(FakeAD(FakeDC(delegated_like_the_wizard(), user_fields=[b'givenName'])))
    assert P.summary(bad).startswith('The service account is missing rights to: ')


CHECKS = [(k[2:].replace('_', ' ').capitalize(), v) for k, v in list(globals().items()) if k.startswith('t_') and callable(v)]

if __name__ == '__main__':
    failed = 0
    for i, (name, fn) in enumerate(CHECKS, 1):
        try:
            fn(); print(f"PASS  {i:2d}. {name}")
        except Exception as e:
            failed += 1; print(f"FAIL  {i:2d}. {name}  ->  {type(e).__name__}: {e}")
    print(f"\n{len(CHECKS) - failed} of {len(CHECKS)} checks passed")
    sys.exit(1 if failed else 0)
