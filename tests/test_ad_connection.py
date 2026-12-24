"""
test_ad_connection.py
=====================
Checks how a kept Active Directory connection is reused (ad_connector.py), and
how AD errors are explained. No domain controller, no web app, no database:
a stand-in connection plays the part of ldap3.

Why: a domain controller closes connections that sit idle (15 minutes by
default). Reusing one gave "socket sending error EOF occurred in violation of
protocol", which used to be reported as a password / LDAPS problem.

Run it from the project folder:
    python tests/test_ad_connection.py
"""
import os
import sys
import types

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# ad_connector reads config.AD_CONFIG; give it a stand-in so no secrets file is needed
_config = types.ModuleType('config')
_config.AD_CONFIG = {'server': 'dc1.example.org', 'base_dn': 'DC=example,DC=org', 'bind_dn': 'svc', 'bind_password': 'x',
                     'users_ou_name': 'Users', 'groups_ou_name': 'Groups'}
_config.GENERATION = 0
sys.modules.setdefault('config', _config)

import ad_connector as A

EOF_ERROR = "Failed to fetch users from Active Directory: ('socket sending errorEOF occurred in violation of protocol (_ssl.c:2428)',)"


class FakeConn:
    """Answers like an ldap3 Connection; dead=True behaves like a socket the DC has closed."""
    def __init__(self, dead=False, closed=False):
        self.dead, self.closed, self.searches, self.unbound = dead, closed, 0, False

    def search(self, *a, **k):
        self.searches += 1
        if self.dead:
            raise Exception('socket sending errorEOF occurred in violation of protocol (_ssl.c:2428)')
        return True

    def unbind(self):
        self.unbound = True


def make(conn, idle_seconds):
    """An ADConnector with a given connection, last used idle_seconds ago, that counts reconnects."""
    c = A.ADConnector.__new__(A.ADConnector)
    c.cfg = dict(_config.AD_CONFIG)
    c.conn = conn
    c._last_used = A.time.monotonic() - idle_seconds
    c.reconnects = 0

    def fake_connect():
        c.reconnects += 1
        c.conn = FakeConn()
        c._last_used = A.time.monotonic()
    c._connect = fake_connect
    return c


def t_a_recently_used_connection_is_reused_without_a_check():
    conn = FakeConn()
    c = make(conn, idle_seconds=5)
    assert c.ensure_alive() is c and c.conn is conn and conn.searches == 0 and c.reconnects == 0

def t_an_idle_connection_that_still_answers_is_kept():
    conn = FakeConn()
    c = make(conn, idle_seconds=600)
    c.ensure_alive()
    assert c.conn is conn and conn.searches == 1 and c.reconnects == 0

def t_an_idle_connection_the_dc_closed_is_replaced():
    conn = FakeConn(dead=True)
    c = make(conn, idle_seconds=1800)
    c.ensure_alive()
    assert c.reconnects == 1 and c.conn is not conn and conn.unbound

def t_a_connection_marked_closed_is_replaced_at_once():
    conn = FakeConn(closed=True)
    c = make(conn, idle_seconds=1)
    c.ensure_alive()
    assert c.reconnects == 1 and conn.searches == 0

def t_after_a_reconnect_the_next_use_needs_no_check():
    c = make(FakeConn(dead=True), idle_seconds=1800)
    c.ensure_alive()
    fresh = c.conn
    c.ensure_alive()
    assert c.reconnects == 1 and fresh.searches == 0

def t_the_kept_default_connector_is_checked_before_reuse():
    import threading
    A._thread_local = threading.local()
    made = []
    real = A.ADConnector

    class Stub:
        def __init__(self):
            self.checked = 0
            made.append(self)
        def ensure_alive(self):
            self.checked += 1
            return self
    sys.modules['mode'] = types.SimpleNamespace(is_demo=lambda: False)
    A.ADConnector = Stub
    try:
        first = A.get_ad_connector()
        second = A.get_ad_connector()
    finally:
        A.ADConnector = real
        del sys.modules['mode']
    assert first is second and len(made) == 1 and first.checked == 1

def t_a_dropped_connection_is_not_called_a_password_problem():
    text = A.friendly_ad_error(EOF_ERROR)
    assert 'closed by the domain controller' in text and 'password' not in text.split('[')[0].lower(), text
    assert EOF_ERROR[:100] in text                                   # the raw error is still shown

def t_tls_setup_problems_are_explained():
    assert 'could not be verified' in A.friendly_ad_error('[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed')
    assert 'port 636' in A.friendly_ad_error('[SSL: WRONG_VERSION_NUMBER] wrong version number')

def t_the_real_ldaps_password_refusal_is_still_recognised():
    text = A.friendly_ad_error('unwillingToPerform - 0000001F: SvcErr: DSID-031A12D2, problem 5003 (WILL_NOT_PERFORM)')
    assert 'only allows setting passwords over a secure (LDAPS) connection' in text

def t_password_policy_errors_are_unchanged():
    assert 'password policy' in A.friendly_ad_error('constraintViolation 0000052D: unicodePwd')



class StrictDC:
    """Records every write. Refuses any pwdLastSet write, and, when told to, 'Password never expires'
    (like a DC where the account lacks "Unexpire Password" on the domain)."""
    def __init__(self, refuse_never_expires=False):
        self.writes, self.result, self.closed, self.refuse = [], {}, False, refuse_never_expires

    def add(self, dn, classes, attrs):
        self.writes.append(('add', dn, dict(attrs)))
        return True

    def modify(self, dn, changes):
        self.writes.append(('modify', dn, {k: v[0][1] for k, v in changes.items()}))
        uac = changes.get('userAccountControl', [(None, [None])])[0][1]
        if 'pwdLastSet' in changes or (self.refuse and uac == ['66048']):
            self.result = {'result': 50, 'description': 'insufficientAccessRights'}
            return False
        return True

    def delete(self, dn):
        self.writes.append(('delete', dn, {}))
        return True


def _creator(**dc):
    c = A.ADConnector.__new__(A.ADConnector)
    c.cfg = dict(_config.AD_CONFIG)
    c.conn = StrictDC(**dc)
    c._last_used = A.time.monotonic()
    c._resolve_users_container_dn = lambda path, root: ('OU=Users,DC=example,DC=org', None)
    return c


def _uac_writes(c):
    return [w[2]['userAccountControl'] for w in c.conn.writes if w[0] == 'modify' and 'userAccountControl' in w[2]]

def t_a_user_with_a_chosen_password_never_expires_and_need_not_change_it():
    c = _creator()
    ok, _temp, error = c.create_user('ana@example.org', 'Ana', 'Diaz', password='Corr3ct-Horse-Battery')
    assert ok and error is None, error
    written = [w[2] for w in c.conn.writes if w[0] == 'modify']
    assert not any('pwdLastSet' in w for w in written), written            # no forced change at next logon
    assert _uac_writes(c) == [['512'], ['66048']], _uac_writes(c)           # enabled, then 'Password never expires'
    assert not any(w[0] == 'delete' for w in c.conn.writes)

def t_a_sync_created_user_is_treated_the_same():
    c = _creator()
    ok, temp, error = c.create_user('ben@example.org', 'Ben', 'Ortiz')
    assert ok and temp and error is None, error
    assert _uac_writes(c) == [['512'], ['66048']], _uac_writes(c)

def t_without_the_right_the_account_is_removed_and_the_right_is_named():
    c = _creator(refuse_never_expires=True)
    ok, _temp, error = c.create_user('cy@example.org', 'Cy', 'Lee', password='Corr3ct-Horse-Battery')
    assert not ok and 'Unexpire Password' in error and 'insufficientAccessRights' in error, error
    assert c.conn.writes[-1][0] == 'delete'                                # no half-made account left behind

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
