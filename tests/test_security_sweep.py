"""
test_security_sweep.py
======================
A sweep over EVERY route the app has, so a new route cannot quietly skip a
protection. It reads the route list from the app itself, so a route added later
is checked too, without anyone remembering to write a test for it.

  1. Signed out: every route except the public few refuses (sign-in page or 401).
  2. Half signed in (password right, no two-step code yet): the same.
  3. Signed in, no form token / CSRF header: every write is refused and changes nothing.
  4. Signed in as a view-only account: every write the role may not make is refused.
  5. Every page sends the browser protections (CSP without inline scripts, no framing,
     nosniff, referrer policy), and the session cookie is HttpOnly and SameSite.
  6. Text people can type (the organization name, a display name) is escaped on every
     page that shows it, and the logo is only ever served as a PNG.
  7. No API answer contains a saved password, key or two-step secret.
  8. Directory administrator accounts (Google super and delegated admins, AD admin
     accounts and protected groups) can be changed or deleted only by the Owner,
     on every route, and the check refuses when it cannot ask the directory.
  9. The domain controller's and the mail server's certificates are checked.
 10. Every refusal says what and why in the same words on every route (403), an
     unknown group is a 404 and a directory that does not answer a 502. An alias or
     ID is checked as the account it names, a Google group as the AD group it syncs
     to (a rename too), every AD a Google connection syncs to is asked, an AD
     search that fails is never "not an admin", and the sync never deletes a
     protected AD account or changes a protected AD group.

No Google, AD or network. Run it from the project folder:
    python tests/test_security_sweep.py
"""
import io
import re
import test_support as T

env = T.build()
H = T.Helpers(env)
app = env.flask_app

# Reachable without signing in, on purpose
PUBLIC = {'login', 'login_cancel', 'healthz', 'public_brand_logo', 'static', 'logout', 'index'}
# Part of the sign-in itself: reachable after the password, before the code
SIGN_IN_STEPS = {'login_setup', 'login_verify'}
WRITE = {'POST', 'PUT', 'PATCH', 'DELETE'}
PLACEHOLDER = {'int': '1', 'path': 'a', 'default': 'x@example.com'}


def routes():
    """(method, url, endpoint) for every route and method, with placeholder values in the URL"""
    out = []
    for rule in app.url_map.iter_rules():
        url = rule.rule
        for conv in re.findall(r'<([^>]+)>', rule.rule):
            kind, _, name = conv.rpartition(':')
            value = PLACEHOLDER.get(kind or 'default', PLACEHOLDER['default'])
            if name == 'kind':
                value = 'users'
            if name == 'item_type':
                value = 'user'
            url = url.replace(f'<{conv}>', value)
        if rule.endpoint == 'static':
            url = '/static/style.css'
        for m in sorted(rule.methods - {'HEAD', 'OPTIONS'}):
            out.append((m, url, rule.endpoint))
    return out


ALL = routes()


def refused_signed_out(resp):
    if resp.status_code in (401, 403):
        return True
    return resp.status_code in (301, 302, 303) and '/login' in resp.headers.get('Location', '')


def call(method, url, csrf=None, client=None):
    c = client or H.client
    headers = {'X-CSRF-Token': csrf} if csrf else {}
    if url.startswith('/api'):
        return c.open(url, method=method, json={}, headers=headers)
    data = {'csrf_token': csrf} if csrf else {}
    return c.open(url, method=method, data=data, headers=headers)


# ---------------------------------------------------------------- 1, 2

def the_route_list_is_read_from_the_app():
    eps = {e for _, _, e in ALL}
    for must in ('api_v2.directory_change', 'settings_account_edit', 'settings_connection_mode', 'settings_branding_save'):
        assert must in eps, must
    assert len(ALL) > 80, len(ALL)


def signed_out_every_private_route_is_refused():
    H.logout()
    bad = []
    for method, url, ep in ALL:
        if ep in PUBLIC or ep in SIGN_IN_STEPS:
            continue
        r = call(method, url)
        if not refused_signed_out(r):
            bad.append((method, url, r.status_code))
    assert not bad, bad


def signed_out_the_sign_in_steps_send_you_back_to_the_password():
    H.logout()
    for ep in SIGN_IN_STEPS:
        url = next(u for m, u, e in ALL if e == ep and m == 'GET')
        r = H.GET(url)
        assert refused_signed_out(r), (url, r.status_code, r.headers.get('Location'))


def set_up_accounts():
    H.enroll('admin')
    H.enroll('viewer')
    H.enroll('helper')
    # Point /settings/roles/<id> at a role that exists, so the check reaches the token test, not a 404
    with app.app_context():
        import json
        role = env.Role(name='Sweep test role', permissions=json.dumps(['view_directory']))
        env.db.session.add(role)
        env.db.session.commit()
        rid = role.id
    ALL[:] = [(m, re.sub(r'^/settings/roles/1(?=/|$)', f'/settings/roles/{rid}', u), e) for m, u, e in ALL]


def half_signed_in_reaches_nothing_but_the_code_page():
    H.logout()
    r = H.login_password('admin')
    assert '/login/verify' in H.location(r), H.location(r)
    bad = []
    for method, url, ep in ALL:
        if ep in PUBLIC or ep in SIGN_IN_STEPS:
            continue
        r = call(method, url, csrf=H.api_token())
        if not refused_signed_out(r):
            bad.append((method, url, r.status_code))
    assert not bad, bad
    H.logout()


# ---------------------------------------------------------------- 3

def snapshot():
    with app.app_context():
        env.db.session.expire_all()
        import database
        return (
            [(a.username, a.email, a.is_active, a.role_id, a.totp_enabled) for a in env.Admin.query.order_by(env.Admin.id)],
            [(r.name, r.permissions) for r in env.Role.query.order_by(env.Role.id)],
            [(i.name, i.enabled, i.sync_enabled) for i in database.Integration.query.order_by(database.Integration.id)],
            [(r.name, r.enabled) for r in database.SyncRule.query.order_by(database.SyncRule.id)],
        )


def signed_in_every_write_without_the_token_is_refused_and_changes_nothing():
    H.sign_in('admin')
    before = snapshot()
    bad = []
    for method, url, ep in ALL:
        if method not in WRITE or ep in ('login', 'login_setup', 'login_verify'):
            continue
        r = call(method, url)                         # no csrf_token, no X-CSRF-Token
        if r.status_code not in (400, 403):
            bad.append((method, url, r.status_code))
        r = call(method, url, csrf='not-the-real-token')
        if r.status_code not in (400, 403):
            bad.append(('forged', method, url, r.status_code))
    assert not bad, bad
    assert snapshot() == before, 'a refused request changed something'
    # still signed in: a refused request does not sign you out or break the session
    assert H.GET('/overview').status_code == 200


# ---------------------------------------------------------------- 4

OWNER_ONLY_OR_MANAGER = (
    'settings_account', 'settings_role', 'settings_connection', 'settings_branding_save',
    'settings_branding_remove_logo', 'settings_ignored', 'api_v2.add_integration', 'api_v2.edit_integration',
    'api_v2.remove_integration', 'api_v2.set_integration_state', 'api_v2.add_rule', 'api_v2.edit_rule',
    'api_v2.remove_rule', 'api_v2.directory_create', 'api_v2.directory_change', 'api_v2.directory_create_many',
    'api_create_', 'api_update_', 'api_delete_', 'api_add_ignored', 'api_remove_ignored', 'api_trigger_sync',
    'api_toggle_email',
)


def a_view_only_account_cannot_make_any_change():
    H.sign_in('viewer')
    before = snapshot()
    token = H.api_token()
    bad = []
    for method, url, ep in ALL:
        if method not in WRITE or not ep.startswith(OWNER_ONLY_OR_MANAGER):
            continue
        if ep.startswith('settings_') and ep in ('settings_account_new',) and method == 'GET':
            continue
        r = call(method, url, csrf=token)
        if r.status_code == 200 or (r.status_code in (301, 302, 303) and 'denied' not in r.headers.get('Location', '') and '/login' not in r.headers.get('Location', '') and r.headers.get('Location', '').rstrip('/').endswith(url.rstrip('/'))):
            bad.append((method, url, r.status_code))
        elif 200 <= r.status_code < 300:
            bad.append((method, url, r.status_code))
    assert not bad, bad
    assert snapshot() == before, 'a view-only account changed something'


def a_view_only_account_cannot_open_the_admin_pages():
    H.sign_in('viewer')
    for url in ('/settings/accounts', '/settings/accounts/new', '/settings/roles', '/settings/roles/new',
                '/settings/branding', '/settings/accounts/1'):
        r = H.GET(url)
        assert r.status_code in (302, 403), (url, r.status_code)


# ---------------------------------------------------------------- 5

def every_page_sends_the_browser_protections():
    H.sign_in('admin')
    pages = ['/overview', '/directory', '/integrations', '/activity', '/settings/profile', '/settings/accounts',
             '/settings/roles', '/settings/branding', '/how-it-works']
    H2 = T.Helpers(env, client=app.test_client(), shared_with=H)
    for url in pages + ['/login']:
        r = (H2 if url == '/login' else H).GET(url)
        assert r.status_code == 200, (url, r.status_code)
        csp = r.headers.get('Content-Security-Policy', '')
        script = re.search(r"script-src([^;]*)", csp)
        assert script and "'unsafe-inline'" not in script.group(1) and "'unsafe-eval'" not in script.group(1), (url, csp)
        assert "frame-ancestors 'none'" in csp or r.headers.get('X-Frame-Options') in ('DENY', 'SAMEORIGIN'), url
        assert "object-src 'none'" in csp, (url, csp)
        assert r.headers.get('X-Content-Type-Options') == 'nosniff', url
        assert r.headers.get('Referrer-Policy'), url
        # Every inline script carries the nonce
        nonce = re.search(r"'nonce-([^']+)'", csp)
        for tag in re.findall(r'<script\b[^>]*>', H.html(r)):
            if 'src=' not in tag and 'application/json' not in tag:     # a JSON data block never runs
                assert nonce and f'nonce="{nonce.group(1)}"' in tag, (url, tag)


def the_session_cookie_is_httponly_and_samesite():
    c = app.test_client()
    token = H.csrf(c.get('/login').get_data(as_text=True))
    r = c.post('/login', data={'username': 'admin', 'password': T.PASSWORD, 'csrf_token': token})
    cookies = [v for k, v in r.headers.items() if k.lower() == 'set-cookie']
    assert cookies, 'signing in sets a session cookie'
    for ck in cookies:
        low = ck.lower()
        assert 'httponly' in low, ck
        assert 'samesite=lax' in low or 'samesite=strict' in low, ck


def signing_in_gives_a_new_session():
    c = app.test_client()
    token = H.csrf(c.get('/login').get_data(as_text=True))
    with c.session_transaction() as s:
        s['planted'] = 'by-an-attacker'
    c.post('/login', data={'username': 'admin', 'password': T.PASSWORD, 'csrf_token': token})
    with c.session_transaction() as s:
        assert 'planted' not in s, 'the session from before the sign-in is thrown away'


# ---------------------------------------------------------------- 6

EVIL = '"><script>alert(1)</script><img src=x onerror=alert(2)>'


def typed_text_is_escaped_everywhere_it_is_shown():
    H.sign_in('admin')
    page = H.html(H.GET('/settings/branding'))
    r = H.client.post('/settings/branding', data={'csrf_token': H.csrf(page), 'org_name': EVIL[:80]},
                      content_type='multipart/form-data')
    assert r.status_code in (200, 302), r.status_code
    H2 = T.Helpers(env, client=app.test_client(), shared_with=H)
    for url, helper in (('/overview', H), ('/directory', H), ('/settings/branding', H), ('/login', H2)):
        html = H.html(helper.GET(url))
        # No tag or attribute got out: the angle brackets and the quote are removed or escaped
        assert '<script>alert' not in html and '<img src=x' not in html, url
        assert 'alert(1)' in html, f'{url}: the name is still shown, as plain text'
    import reset_portal as rp
    rp.RUN_IN_BACKGROUND = False
    portal = rp.create_app()
    portal.config['TESTING'] = True
    pc = portal.test_client()
    pc.environ_base['wsgi.url_scheme'] = 'https'
    html = pc.get('/').get_data(as_text=True)
    assert '<script>alert(1)' not in html, 'reset page'


def the_logo_is_only_ever_served_as_a_png():
    H.sign_in('admin')
    page = H.html(H.GET('/settings/branding'))
    svg = b'<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>'
    H.client.post('/settings/branding', data={'csrf_token': H.csrf(page), 'org_name': 'Org',
                                              'logo': (io.BytesIO(svg), 'logo.svg')}, content_type='multipart/form-data')
    for url in ('/branding/logo', '/settings/branding/logo'):
        r = H.GET(url)
        if r.status_code == 200:
            assert r.headers.get('Content-Type', '').startswith('image/png'), (url, r.headers.get('Content-Type'))
            assert b'<script' not in r.data and b'<svg' not in r.data, url
            assert r.headers.get('X-Content-Type-Options') == 'nosniff', url
        else:
            assert r.status_code == 404, (url, r.status_code)


# ---------------------------------------------------------------- 7

def no_api_answer_holds_a_secret():
    H.sign_in('admin')
    import config
    words = []
    for k in ('flask_secret_key', 'admin_password', 'ad_bind_password', 'smtp_password'):
        v = config.get(k) if hasattr(config, 'get') else None
        if v and len(str(v)) > 5:
            words.append(str(v))
    words += ['test-secret-key', 'password_hash', 'totp_secret', 'twofa_secret', 'pbkdf2:', 'BEGIN PRIVATE KEY']
    bad = []
    for method, url, ep in ALL:
        if method != 'GET' or not url.startswith('/api'):
            continue
        body = H.GET(url).get_data(as_text=True)
        for w in words:
            if w in body:
                bad.append((url, w[:12]))
    assert not bad, bad


# ---------------------------------------------------------------- 8, 9

ADMIN_USER = 'malvarez@example.com'      # the sample company's Google super admin (and AD administrator)
PLAIN_USER = 'dkim@example.com'


def give_helper(perms):
    with app.app_context():
        import json
        a = env.Admin.query.filter_by(username='helper').first()
        a.role = 'custom'
        a.custom_permissions = json.dumps(perms)
        env.db.session.commit()


def counts_of(action):
    with app.app_context():
        return env.AuditLog.query.filter_by(action=action, status='failed').count()


def only_the_owner_can_change_a_directory_administrator():
    give_helper(['create_user', 'edit_user', 'delete_user', 'create_group', 'edit_group', 'delete_group'])
    H.sign_in('helper')
    before_log = counts_of('edit_user')
    calls = [
        ('PUT', f'/api/v2/directory/1/users/{ADMIN_USER}', {'password': 'Attacker#Pass123', 'confirmPassword': 'Attacker#Pass123'}),
        ('PUT', f'/api/v2/directory/1/users/{ADMIN_USER}', {'firstName': 'Mallory'}),
        ('DELETE', f'/api/v2/directory/1/users/{ADMIN_USER}', {}),
        ('PUT', f'/api/v2/directory/2/users/{ADMIN_USER}', {'password': 'Attacker#Pass123'}),
        ('DELETE', f'/api/v2/directory/2/users/{ADMIN_USER}', {}),
        ('PUT', f'/api/users/{ADMIN_USER}', {'password': 'Attacker#Pass123'}),
        ('DELETE', f'/api/users/{ADMIN_USER}', {}),
    ]
    for method, url, body in calls:
        r = H.api(method, url, body)
        assert r.status_code == 403, (method, url, r.status_code, r.get_data(as_text=True)[:200])
        assert 'Only the Owner' in r.get_json()['error'], r.get_json()
    assert counts_of('edit_user') > before_log, 'the refusal is in the activity log'
    # An ordinary person can still be changed by the same account
    r = H.api('PUT', f'/api/v2/directory/1/users/{PLAIN_USER}', {'firstName': 'Daniel'})
    assert r.status_code == 200, (r.status_code, r.get_data(as_text=True)[:200])


def an_ad_admin_group_is_off_limits_too():
    import mock_connectors
    mock_connectors.get_mock_ad()._add_group('Domain Admins', 'Built in')
    H.sign_in('helper')
    for method, body in (('PUT', {'members': ['helper@x.org']}), ('DELETE', {})):
        r = H.api(method, '/api/v2/directory/2/groups/DomainAdmins', body)
        assert r.status_code == 403, (method, r.status_code, r.get_data(as_text=True)[:200])


def the_check_fails_closed():
    import mock_connectors
    cls = mock_connectors.MockGWSConnector
    original = cls.get_user_security_info
    cls.get_user_security_info = lambda self, email: (_ for _ in ()).throw(RuntimeError('Google did not answer'))
    try:
        H.sign_in('helper')
        r = H.api('PUT', f'/api/v2/directory/1/users/{PLAIN_USER}', {'firstName': 'Dan'})
        assert r.status_code == 502, (r.status_code, r.get_json())
        assert r.get_json()['error'] == (f'Nothing was changed: Google Workspace could not be asked whether {PLAIN_USER} '
                                         'is an administrator (Google did not answer). Try again, or ask the Owner.'), r.get_json()
    finally:
        cls.get_user_security_info = original
    ad_cls = mock_connectors.MockADConnector
    ad_original = ad_cls.protected_user_reason
    ad_cls.protected_user_reason = lambda self, email: (_ for _ in ()).throw(RuntimeError('the domain controller did not answer'))
    try:
        for url in (f'/api/v2/directory/1/users/{PLAIN_USER}', f'/api/users/{PLAIN_USER}'):
            r = H.api('PUT', url, {'firstName': 'Dan'})
            assert r.status_code == 502, (url, r.status_code, r.get_json())
            assert r.get_json()['error'] == (f'Nothing was changed: Active Directory could not be asked whether {PLAIN_USER} is an '
                                             'administrator account (the domain controller did not answer). Try again, or ask the Owner.')
    finally:
        ad_cls.protected_user_reason = ad_original


def the_owner_can_still_change_an_administrator():
    H.sign_in('admin')
    r = H.api('PUT', f'/api/v2/directory/1/users/{ADMIN_USER}', {'firstName': 'Maria'})
    assert r.status_code == 200, (r.status_code, r.get_data(as_text=True)[:200])


def ad_certificates_are_checked_once_turned_on():
    import ssl
    from ad_connector import ADConnector
    c = ADConnector.__new__(ADConnector)
    c.__dict__['_cfg'] = {'tls_validate': True}
    assert c._tls().validate == ssl.CERT_REQUIRED
    c.__dict__['_cfg'] = {'tls_validate': False, 'tls_ca_file': __file__}
    t = c._tls()
    assert t.validate == ssl.CERT_REQUIRED and t.ca_certs_file == __file__, 'a CA file turns checking on'
    c.__dict__['_cfg'] = {'tls_ca_file': 'C:/nowhere/ca.pem'}
    try:
        c._tls()
        raise AssertionError('a missing CA file must stop the connection')
    except Exception as e:
        assert 'not found' in str(e), e
    c.__dict__['_cfg'] = {}
    assert c._tls().validate == ssl.CERT_NONE, 'an older install that never turned it on is said plainly'
    # The saved settings reach the default connection, at start and on reload
    import config
    config._apply(dict(config.SECRETS, ad_tls_validate=True, ad_tls_ca_file=''))
    assert config.AD_CONFIG['tls_validate'] is True
    config._apply(dict(config.SECRETS, ad_tls_validate='no', ad_tls_ca_file=''))
    assert config.AD_CONFIG['tls_validate'] is False
    config._apply(dict(config.SECRETS, ad_tls_validate=False))


def every_email_checks_the_mail_server_certificate():
    import smtplib, ssl
    seen = []

    class Mail:
        def __init__(self, *a, **k): pass
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def starttls(self, context=None):
            seen.append(context is not None and context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname)
        def login(self, *a): pass
        def send_message(self, *a): pass
        def noop(self): return (250, b'ok')

    real = smtplib.SMTP
    smtplib.SMTP = Mail
    try:
        import connection_test, reset_portal, sync_engine
        import config
        config.SMTP_CONFIG.update(from_address='it@example.com', password='x')
        with app.app_context():
            connection_test.check_email()
            reset_portal.send_mail('a@example.com', 'Subject', 'Body')
            engine = sync_engine.SyncEngine.__new__(sync_engine.SyncEngine)
            engine.log = lambda *a, **k: None
            import mode
            from database import AppSettings
            st = AppSettings.get_or_create()
            st.send_emails = True                 # the welcome email is switched on
            env.db.session.commit()
            was = mode.is_demo
            mode.is_demo = lambda: False          # only for this call: Demo never sends the welcome email
            try:
                engine._send_user_email('a@example.com', 'A B', 'ab', 'Temp#1234567')
            finally:
                mode.is_demo = was
    finally:
        smtplib.SMTP = real
    assert len(seen) == 3 and all(seen), seen


# ---------------------------------------------------------------- sessions, sign-in form, limits

def _copy_of(client):
    """A second browser holding the same session cookie (a stolen copy)"""
    thief = app.test_client()
    thief.set_cookie('session', client.get_cookie('session').value, domain='localhost')
    return thief


def _signed_in(client):
    return client.get('/settings/profile').status_code == 200


def _token(client):
    return H.csrf(client.get('/settings/profile').get_data(as_text=True))


def a_new_password_signs_out_every_other_session():
    H.sign_in('viewer')
    thief = _copy_of(H.client)
    assert _signed_in(thief)
    new = 'river stone lantern'
    r = H.POST('/settings/profile/password', {'csrf_token': _token(H.client), 'current_password': H.pw('viewer'),
                                              'new_password': new, 'confirm_password': new})
    assert r.status_code == 302, r.status_code
    H.passwords['viewer'] = new
    assert not _signed_in(thief), 'a copied cookie stops working after a password change'
    assert _signed_in(H.client), 'the person who changed it stays signed in'


def an_administrator_change_signs_the_account_out():
    vid = H.row('viewer').id

    def change(path, form):
        r = H.POST(path, dict(form, csrf_token=_token(H.client), code=H.fresh_code('admin')))
        assert r.status_code == 302 and 'error' not in H.location(r), (path, r.status_code, H.location(r))

    # A password set by an administrator
    H.sign_in('viewer')
    victim = _copy_of(H.client)
    H.sign_in('admin')
    change(f'/settings/accounts/{vid}/password', {'password': 'meadow copper violin', 'confirm_password': 'meadow copper violin'})
    H.passwords['viewer'] = 'meadow copper violin'
    assert not _signed_in(victim), 'still signed in after an administrator set a new password'

    # Deactivated, then reactivated: a session from before never comes back
    H.sign_in('viewer')
    victim = _copy_of(H.client)
    H.sign_in('admin')
    change(f'/settings/accounts/{vid}/active', {'active': '0'})
    assert not _signed_in(victim), 'still signed in while deactivated'
    change(f'/settings/accounts/{vid}/active', {'active': '1'})
    assert not _signed_in(victim), 'an old session came back after reactivation'


def a_session_ends_after_twelve_hours_and_belongs_to_one_account():
    import time as _t
    H.sign_in('viewer')
    with H.client.session_transaction() as s:
        s['login_at'] = _t.time() - 12 * 3600 - 60
    assert not _signed_in(H.client), 'twelve hours is the longest a sign-in lasts'
    H.sign_in('viewer')
    with H.client.session_transaction() as s:
        s['account'] = '2001-01-01T00:00:00'        # what a deleted account's cookie looks like to a new account with its id
    assert not _signed_in(H.client), 'a cookie for another account with the same id is refused'


def signing_in_and_out_need_the_form_token():
    c = app.test_client()
    c.get('/login')
    r = c.post('/login', data={'username': 'admin', 'password': H.pw('admin')})
    assert r.status_code == 400 and '/login/verify' not in r.headers.get('Location', ''), r.status_code
    H.sign_in('viewer')
    H.client.get('/logout')                          # a link from another site has no token
    assert _signed_in(H.client), 'signing out needs the token'
    H.logout()
    assert not _signed_in(H.client)


def wrong_passwords_sent_at_once_are_all_counted():
    import threading
    H.logout()
    token = H.csrf(H.client.get('/login').get_data(as_text=True))
    with H.client.session_transaction() as s:
        copied = dict(s)
    gate = threading.Barrier(12)
    def guess(i):
        c = app.test_client()
        with c.session_transaction() as s:
            s.update(copied)
        gate.wait()
        c.post('/login', data={'username': 'helper', 'password': f'wrong guess number {i}', 'csrf_token': token})
    threads = [threading.Thread(target=guess, args=(i,)) for i in range(12)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert H.row('helper').login_locked_until is not None, 'twelve guesses at once lock the account like twelve in a row'
    with app.app_context():
        a = env.Admin.query.filter_by(username='helper').first()
        a.login_locked_until, a.login_failed_attempts = None, 0
        env.db.session.commit()


def big_requests_are_refused_and_nothing_is_cached():
    c = app.test_client()
    assert c.post('/login', data={'username': 'x' * (5 * 1024 * 1024)}).status_code == 413
    H.sign_in('admin')
    for url in ('/overview', '/api/v2/integrations', '/settings/profile'):
        assert H.client.get(url).headers.get('Cache-Control') == 'no-store', url
    assert 'no-store' not in (H.client.get('/static/js/app.js').headers.get('Cache-Control') or '')
    r = H.client.get('/api/users?page=abc&limit=0')
    assert r.status_code == 200 and r.is_json, r.status_code
    r = H.client.post('/api/settings/email', json={'send_emails': 'yes'}, headers={'X-CSRF-Token': H.api_token()})
    text = r.get_data(as_text=True)
    assert r.status_code == 400 and 'INSERT' not in text and 'UPDATE' not in text, (r.status_code, text)
    with app.app_context():
        env.AuditLog.log_action('y' * 100000, 'login', 't' * 5000, 'failed', source='z' * 1000)
        row = env.AuditLog.query.order_by(env.AuditLog.id.desc()).first()
        assert len(row.admin_username) == 80 and len(row.target) == 255 and len(row.source) == 120


def _groups_of(email):
    from mock_connectors import get_mock_gws
    return get_mock_gws().get_group_members_for_user(email) or []


def an_edit_never_removes_memberships_it_did_not_mention():
    H.sign_in('admin')
    tok = {'X-CSRF-Token': H.api_token()}
    user = next(u for u in ('dkim@example.com', 'praman@example.com', 'lwalsh@example.com') if _groups_of(u))
    before = sorted(_groups_of(user))
    r = H.client.put(f'/api/v2/directory/1/users/{user}', json={'firstName': 'Dana'}, headers=tok)
    assert r.status_code == 200, r.get_data(as_text=True)
    assert sorted(_groups_of(user)) == before, 'leaving out "groups" changes no membership'
    # The same address in other capitals is the same member: nobody is removed
    group = before[0]
    members = H.client.get(f'/api/v2/directory/1/groups/{group}/members').get_json()['members']
    r = H.client.put(f'/api/v2/directory/1/groups/{group}', json={'members': [m.upper() for m in members]}, headers=tok)
    assert r.status_code == 200, r.get_data(as_text=True)
    after = H.client.get(f'/api/v2/directory/1/groups/{group}/members').get_json()['members']
    assert sorted(m.lower() for m in after) == sorted(m.lower() for m in members), (members, after)


# ---------------------------------------------------------------- 10

PERMS = ['create_user', 'edit_user', 'delete_user', 'create_group', 'edit_group', 'delete_group']
OWNER_ONLY_USERS = 'Only the Owner can change or delete administrator accounts.'
OWNER_ONLY_GROUPS = 'Only the Owner can change or delete protected groups and the groups that sync to them.'
ADMIN_COUNT = 'is marked by Active Directory as protected (adminCount=1: it is, or was, inside an administrator group)'


def every_refusal_says_why_in_the_same_words_on_every_route():
    give_helper(PERMS)
    H.sign_in('helper')
    google = [H.api('PUT', f'/api/v2/directory/1/users/{ADMIN_USER}', {'firstName': 'M'}),
              H.api('PUT', f'/api/users/{ADMIN_USER}', {'firstName': 'M'}),
              H.api('DELETE', f'/api/v2/directory/1/users/{ADMIN_USER}', {}),
              H.api('DELETE', f'/api/users/{ADMIN_USER}', {})]
    assert [r.status_code for r in google] == [403] * 4, [r.status_code for r in google]
    texts = {r.get_json()['error'] for r in google}
    assert texts == {f'Nothing was changed: {ADMIN_USER} is a Google Workspace super admin. {OWNER_ONLY_USERS}'}, texts
    r = H.api('PUT', f'/api/v2/directory/2/users/{ADMIN_USER}', {'firstName': 'M'})
    assert r.status_code == 403, r.get_json()
    assert r.get_json()['error'] == f'Nothing was changed: {ADMIN_USER} is in the Active Directory group Domain Admins. {OWNER_ONLY_USERS}'


def an_alias_or_id_is_checked_as_the_account_it_names():
    import mock_connectors
    cls = mock_connectors.MockGWSConnector
    original = cls.get_user_security_info

    def info(self, ident):                     # an alias and an ID of an AD administrator who is no Google admin
        if (ident or '').lower() in ('maria@example.com', '117000000000000000001'):
            return dict(original(self, ADMIN_USER), isAdmin=False)
        return original(self, ident)
    cls.get_user_security_info = info
    try:
        H.sign_in('helper')
        for ident in ('maria@example.com', '117000000000000000001'):
            for method, url in (('DELETE', f'/api/users/{ident}'), ('DELETE', f'/api/v2/directory/1/users/{ident}'),
                                ('PUT', f'/api/users/{ident}'), ('PUT', f'/api/v2/directory/1/users/{ident}')):
                r = H.api(method, url, {'password': 'Attacker#Pass123'} if method == 'PUT' else {})
                assert r.status_code == 403, (method, url, r.status_code, r.get_json())
                assert r.get_json()['error'] == (f'Nothing was changed: {ident} (the account {ADMIN_USER}) is in the Active '
                                                 f'Directory group Domain Admins. {OWNER_ONLY_USERS}'), r.get_json()
    finally:
        cls.get_user_security_info = original
    assert mock_connectors.get_mock_gws()._user(ADMIN_USER), 'nothing was deleted'


def a_group_that_syncs_to_a_protected_ad_group_is_refused():
    import mock_connectors
    ad = mock_connectors.get_mock_ad()
    ad.groups['Staff']['protected'] = ADMIN_COUNT
    try:
        give_helper(PERMS)
        H.sign_in('helper')
        staff = 'staff@example.com'
        why = (f'Nothing was changed: {staff} syncs to the Active Directory group Staff, which {ADMIN_COUNT}. {OWNER_ONLY_GROUPS}')
        for method, url, body in (('PUT', f'/api/v2/directory/1/groups/{staff}', {'members': ['helper@example.com']}),
                                  ('PUT', f'/api/groups/{staff}', {'description': 'x'}),
                                  ('DELETE', f'/api/v2/directory/1/groups/{staff}', {}),
                                  ('DELETE', f'/api/groups/{staff}', {})):
            r = H.api(method, url, body)
            assert r.status_code == 403, (method, url, r.status_code, r.get_json())
            assert r.get_json()['error'] == why, r.get_json()
        r = H.api('PUT', '/api/v2/directory/2/groups/Staff', {'description': 'x'})
        assert r.status_code == 403 and r.get_json()['error'] == f'Nothing was changed: Staff {ADMIN_COUNT}. {OWNER_ONLY_GROUPS}', r.get_json()
        # Renaming an ordinary group to an administrator group's name
        for url in ('/api/v2/directory/1/groups/facilities@example.com', '/api/groups/facilities@example.com'):
            r = H.api('PUT', url, {'name': 'Domain Admins'})
            assert r.status_code == 403, (url, r.status_code, r.get_json())
            assert r.get_json()['error'] == (
                'Nothing was changed: renaming facilities@example.com to "Domain Admins" would make it sync to the Active '
                'Directory group DomainAdmins, which is, or is named like, a built-in Active Directory administrator group. '
                f'{OWNER_ONLY_GROUPS}'), r.get_json()
        # An address that is not a group's main address cannot be checked: 404, and its new name alone is not enough
        for url in ('/api/v2/directory/1/groups/staff-team@example.com', '/api/groups/staff-team@example.com'):
            r = H.api('PUT', url, {'name': 'Harmless'})
            assert r.status_code == 404, (url, r.status_code, r.get_json())
            assert r.get_json()['error'] == ("Nothing was changed: staff-team@example.com is not the main address of a group here "
                                             "(use the group's main email address, or refresh the page if the group is new)."), r.get_json()
        # An ordinary group can still be changed by the same account
        r = H.api('PUT', '/api/v2/directory/1/groups/volunteers@example.com', {'description': 'Volunteer team'})
        assert r.status_code == 200, (r.status_code, r.get_json())
        assert H.api('PUT', f'/api/v2/directory/1/groups/{staff}', {'members': []}).status_code == 403
        H.sign_in('admin')
        r = H.api('PUT', f'/api/v2/directory/1/groups/{staff}', {'description': 'All paid staff'})
        assert r.status_code == 200, ('the Owner still can', r.status_code, r.get_json())
    finally:
        ad.groups['Staff'].pop('protected', None)


def an_ad_search_that_fails_never_reads_as_not_an_admin():
    from ad_connector import ADConnector

    class Entry:
        def __init__(self, attrs):
            self.entry_attributes_as_dict = attrs

    class Conn:
        closed = False

        def __init__(self, outcome, entries=()):
            self.outcome, self.found, self.result, self.entries = outcome, list(entries), None, []

        def search(self, base, flt, **kw):
            self.result = {'description': self.outcome, 'message': ''}
            self.entries = self.found if self.outcome == 'success' else []
            return self.outcome == 'success'

    ad = ADConnector.__new__(ADConnector)
    ad.cfg = {'base_dn': 'OU=Missing,DC=corp,DC=example,DC=com'}
    ad.ensure_alive = lambda: ad
    for outcome, words in (('noSuchObject', 'the base DN OU=Missing,DC=corp,DC=example,DC=com was not found in Active Directory'),
                           ('insufficientAccessRights', 'the service account is not allowed to search Active Directory'),
                           ('busy', 'Active Directory did not answer the search (busy)')):
        ad.conn = Conn(outcome)
        for check in (ad.protected_user_reason, ad.is_protected_user, ad.protected_group_reason, ad.is_protected_group):
            try:
                answer = check('helpers')
            except Exception as e:
                assert words in str(e), (outcome, str(e))
            else:
                raise AssertionError(f'{check.__name__} answered {answer!r} although AD said {outcome}')
    ad.conn = Conn('success')
    assert ad.protected_user_reason('nobody@example.com') is None and ad.protected_group_reason('Helpers') is None
    ad.conn = Conn('success', [Entry({'adminCount': [], 'memberOf': ['CN=Domain Admins,CN=Users,DC=corp,DC=example,DC=com']})])
    assert ad.protected_user_reason('a@example.com') == 'is in the Active Directory group Domain Admins'
    ad.conn = Conn('success', [Entry({'adminCount': [1], 'memberOf': ['CN=Helpers,OU=Groups,DC=corp,DC=example,DC=com']})])
    assert ad.protected_user_reason('a@example.com').startswith('is marked by Active Directory as an administrator account')
    ad.conn = Conn('success', [Entry({'adminCount': [1], 'isCriticalSystemObject': [], 'cn': ['Helpers']})])
    assert ad.protected_group_reason('Helpers') == ADMIN_COUNT
    ad.conn = Conn('success', [Entry({'adminCount': [], 'isCriticalSystemObject': [True], 'cn': ['Helpers']})])
    assert ad.protected_group_reason('Helpers') == 'is a critical Active Directory system object'
    assert ad.protected_group_reason('Enterprise Admins') == ADConnector.NAME_REASON


def the_sync_leaves_protected_ad_groups_alone():
    import mock_connectors
    from sync_engine import SyncEngine
    mock_connectors.reset_demo_data()
    ad = mock_connectors.get_mock_ad()
    ad.groups['Staff']['protected'] = ADMIN_COUNT              # as adminCount=1 would
    ad._add_group('Domain Admins', 'Built in')                 # in AD only, so a sync would delete it
    staff_before = list(ad.groups['Staff']['members'])
    H.sign_in('admin')
    p = H.api('GET', '/api/sync-preview').get_json()
    assert 'error' not in p, p
    found = {g['sam_name']: g for g in p['protected_groups']}
    assert found.get('Staff', {}).get('detail') == f'The sync leaves it alone (members not changed): it {ADMIN_COUNT}.', p['protected_groups']
    assert found.get('DomainAdmins', {}).get('detail') == ('The sync leaves it alone (not deleted): it is, or is named like, '
                                                          'a built-in Active Directory administrator group.'), p['protected_groups']
    assert not any(c['sam_name'] == 'Staff' for c in p['group_membership_changes']), p['group_membership_changes']
    assert not any(g['sam_name'] == 'DomainAdmins' for g in p['groups_to_delete']), p['groups_to_delete']
    r = H.api('POST', '/api/sync')
    assert r.status_code == 200 and r.get_json()['success'], r.get_json()
    assert ad.groups['Staff']['members'] == staff_before, 'members of a protected group are not changed'
    assert 'DomainAdmins' in ad.groups, 'a protected group is not deleted'
    assert ad.groups['Volunteers']['members'], 'an ordinary group is still synced'
    with app.app_context():
        engine = SyncEngine()
        engine.sync()
    lines = [l.split('] ', 1)[1] for l in engine.sync_log if "[SKIP] Group 'Staff'" in l or "[SKIP] Group 'DomainAdmins'" in l]
    assert f"[SKIP] Group 'Staff' {ADMIN_COUNT}: the sync leaves it alone (members not changed). Change it in Active Directory itself." in lines, lines
    assert any('(not deleted)' in l for l in lines), lines
    ad.groups['Staff'].pop('protected', None)
    mock_connectors.reset_demo_data()


def the_sync_never_deletes_a_protected_ad_account():
    """However the Google account went (Google's own console, or while a rule was off), AD keeps the administrator"""
    import mock_connectors
    from sync_engine import SyncEngine
    mock_connectors.reset_demo_data()
    gws, ad = mock_connectors.get_mock_gws(), mock_connectors.get_mock_ad()
    gws.users = [u for u in gws.users if u['email'].lower() != ADMIN_USER]       # gone from Google
    H.sign_in('admin')
    p = H.api('GET', '/api/sync-preview').get_json()
    assert 'error' not in p, p
    found = {u['name']: u for u in p['protected_users']}
    assert found.get(ADMIN_USER, {}).get('detail') == ('The sync leaves it alone (not deleted): it is in the Active Directory '
                                                      'group Domain Admins.'), p['protected_users']
    assert not any(u['email'] == ADMIN_USER for u in p['users_to_delete']), p['users_to_delete']
    assert any(u['email'] == 'old.contractor@example.com' for u in p['users_to_delete']), 'an ordinary account still goes'
    r = H.api('POST', '/api/sync')
    assert r.status_code == 200 and r.get_json()['success'], r.get_json()
    assert ad.has_user(ADMIN_USER), 'the administrator account is still in AD'
    assert not ad.has_user('old.contractor@example.com'), 'the ordinary account was deleted'
    with app.app_context():
        engine = SyncEngine()
        engine.sync()
    lines = [l.split('] ', 1)[1] for l in engine.sync_log if f"[SKIP] User '{ADMIN_USER}'" in l]
    assert lines == [f"[SKIP] User '{ADMIN_USER}' is in the Active Directory group Domain Admins: the sync leaves it alone "
                     "(not deleted). Change it in Active Directory itself."], lines
    mock_connectors.reset_demo_data()


def the_sync_asks_ad_again_just_before_a_delete():
    """The list said ordinary, AD now says administrator (or cannot answer): the account stays"""
    import mock_connectors
    from sync_engine import SyncEngine
    cls = mock_connectors.MockADConnector
    listed, asked = cls.protected_user_reason_of, cls.protected_user_reason
    victim = 'old.contractor@example.com'
    for answer, expected in (
            (lambda self, email: 'is in the Active Directory group Domain Admins' if email.lower() == victim else None,
             f"[SKIP] User '{victim}' is in the Active Directory group Domain Admins: the sync leaves it alone (not deleted). "
             "Change it in Active Directory itself."),
            (lambda self, email: (_ for _ in ()).throw(RuntimeError('the domain controller did not answer')),
             f"[SKIP] User '{victim}' was not deleted: Active Directory could not be asked whether it is an administrator "
             "account (the domain controller did not answer).")):
        mock_connectors.reset_demo_data()
        cls.protected_user_reason_of = lambda self, user: None          # the list says nobody is protected
        cls.protected_user_reason = answer
        try:
            with app.app_context():
                engine = SyncEngine()
                engine.sync()
        finally:
            cls.protected_user_reason_of, cls.protected_user_reason = listed, asked
        assert mock_connectors.get_mock_ad().has_user(victim), 'the account is still in AD'
        lines = [l.split('] ', 1)[1] for l in engine.sync_log if f"User '{victim}'" in l]
        assert lines == [expected], lines
    mock_connectors.reset_demo_data()


def an_address_shared_by_two_ad_accounts_is_never_deleted():
    """AD does not keep mail unique: an ordinary account may carry an administrator's address"""
    from ldap3 import Server, Connection, MOCK_SYNC, OFFLINE_AD_2012_R2
    from ad_connector import ADConnector
    from sync_engine import SyncEngine
    base = 'OU=Org,DC=corp,DC=example,DC=com'
    conn = Connection(Server('dc', get_info=OFFLINE_AD_2012_R2), user='cn=svc', password='x', client_strategy=MOCK_SYNC)
    conn.strategy.add_entry('cn=svc', {'userPassword': 'x', 'sn': 'svc'})
    conn.bind()
    conn.strategy.add_entry(base, {'objectClass': ['organizationalUnit'], 'ou': 'Org'})
    conn.strategy.add_entry(f'CN=Admin,{base}', {'objectClass': ['user'], 'objectCategory': 'person', 'mail': 'it@corp.example.com',
                                                 'userPrincipalName': 'admin@corp.example.com',
                                                 'memberOf': ['CN=Domain Admins,CN=Users,DC=corp,DC=example,DC=com']})
    conn.strategy.add_entry(f'CN=Decoy,{base}', {'objectClass': ['user'], 'objectCategory': 'person', 'mail': 'admin@corp.example.com'})
    ad = ADConnector.__new__(ADConnector)
    ad.cfg = {'base_dn': base}
    ad.conn = conn
    ad.ensure_alive = lambda: ad
    ok, error = ad.delete_user('admin@corp.example.com')
    assert not ok and 'belongs to 2 Active Directory accounts, so none was deleted' in error, (ok, error)
    assert ad.protected_user_reason('admin@corp.example.com') == 'is in the Active Directory group Domain Admins'
    engine = SyncEngine.__new__(SyncEngine)
    engine.ad = ad
    found = engine._protected_by_address(ad.get_all_users())
    assert found.get('admin@corp.example.com') == 'is in the Active Directory group Domain Admins', found
    assert found.get('it@corp.example.com') == 'is in the Active Directory group Domain Admins', found
    kept = {str(dn).lower() for dn in conn.strategy.entries}
    assert f'cn=admin,{base}'.lower() in kept and f'cn=decoy,{base}'.lower() in kept, ('nothing was deleted', kept)


def _add_rule(source_id, destination_id, name):
    with app.app_context():
        from database import SyncRule, db
        rule = SyncRule(name=name, source_id=source_id, destination_id=destination_id)
        db.session.add(rule)
        db.session.commit()
        return rule.id


def _add_connection(provider_type, name):
    with app.app_context():
        from database import Integration, db
        row = Integration(provider_type=provider_type, name=name, config_source='stored', config_json='{}')
        db.session.add(row)
        db.session.commit()
        return row.id


def _set(model, row_id, **values):
    with app.app_context():
        from database import db
        import database
        row = db.session.get(getattr(database, model), row_id)
        for k, v in values.items():
            setattr(row, k, v)
        db.session.commit()


def every_sync_destination_is_checked():
    """A Google connection that syncs to two ADs: an administrator in the second one is protected too"""
    import providers.demo_fixtures as fx
    branch = _add_connection('active_directory', 'Branch AD')
    rule = _add_rule(1, branch, 'Google to Branch AD')
    original = fx.FixtureAD.protected_user_reason
    fx.FixtureAD.protected_user_reason = lambda self, email: (
        'is in the Active Directory group Domain Admins' if (email or '').lower() == PLAIN_USER else None)
    try:
        give_helper(PERMS)
        H.sign_in('helper')
        for method, url in (('DELETE', f'/api/v2/directory/1/users/{PLAIN_USER}'), ('DELETE', f'/api/users/{PLAIN_USER}'),
                            ('PUT', f'/api/users/{PLAIN_USER}'), ('PUT', f'/api/v2/directory/1/users/{PLAIN_USER}')):
            r = H.api(method, url, {'firstName': 'Dan'} if method == 'PUT' else {})
            assert r.status_code == 403, (method, url, r.status_code, r.get_json())
            assert r.get_json()['error'] == f'Nothing was changed: {PLAIN_USER} is in the Active Directory group Domain Admins. {OWNER_ONLY_USERS}'
        _set('SyncRule', rule, enabled=False)      # the rule is off: no sync reaches Branch AD
        r = H.api('PUT', f'/api/v2/directory/1/users/{PLAIN_USER}', {'firstName': 'Daniel'})
        assert r.status_code == 200, (r.status_code, r.get_json())
    finally:
        fx.FixtureAD.protected_user_reason = original
        with app.app_context():
            from database import SyncRule, Integration, db
            db.session.delete(db.session.get(SyncRule, rule))
            db.session.delete(db.session.get(Integration, branch))
            db.session.commit()


def the_older_routes_follow_their_own_google_connection():
    """Another connection's rule comes first: the older routes still check and write the AD their Google syncs to"""
    import mock_connectors
    other_google = _add_connection('google_workspace', 'Other Google')
    other_ad = _add_connection('active_directory', 'Other AD')
    made = _add_rule(other_google, other_ad, 'Other Google to Other AD')
    with app.app_context():
        from database import db
        db.session.execute(db.text('UPDATE sync_rules SET id = 0 WHERE id = :i'), {'i': made})   # now the first rule
        db.session.commit()
        import integrations
        assert integrations.default_rule().source_id == other_google
    ad_cls = mock_connectors.MockADConnector
    original = ad_cls.protected_user_reason
    ad_cls.protected_user_reason = lambda self, email: (
        'is in the Active Directory group Domain Admins' if (email or '').lower() == PLAIN_USER else original(self, email))
    try:
        give_helper(PERMS)
        H.sign_in('helper')
        r = H.api('DELETE', f'/api/users/{PLAIN_USER}', {})
        assert r.status_code == 403, (r.status_code, r.get_json())
        assert r.get_json()['error'] == f'Nothing was changed: {PLAIN_USER} is in the Active Directory group Domain Admins. {OWNER_ONLY_USERS}'
        H.sign_in('admin')
        r = H.api('POST', '/api/users', {'email': 'new.person@example.com', 'firstName': 'New', 'lastName': 'Person',
                                         'password': 'Quiet-Harbor-Lantern-42', 'confirmPassword': 'Quiet-Harbor-Lantern-42'})
        assert r.status_code in (200, 201), ('created in Google and its own AD', r.status_code, r.get_json())
        assert mock_connectors.get_mock_ad().has_user('new.person@example.com'), 'the account is in the AD this Google syncs to'
    finally:
        ad_cls.protected_user_reason = original
        with app.app_context():
            from database import SyncRule, Integration, db
            db.session.delete(db.session.get(SyncRule, 0))
            for row_id in (other_ad, other_google):
                db.session.delete(db.session.get(Integration, row_id))
            db.session.commit()


steps = [
    ('the route list is read from the app', the_route_list_is_read_from_the_app),
    ('signed out: every private route is refused', signed_out_every_private_route_is_refused),
    ('signed out: the sign-in steps go back to the password', signed_out_the_sign_in_steps_send_you_back_to_the_password),
    ('set up accounts', set_up_accounts),
    ('half signed in: nothing but the code page', half_signed_in_reaches_nothing_but_the_code_page),
    ('every write without the token is refused and changes nothing', signed_in_every_write_without_the_token_is_refused_and_changes_nothing),
    ('a view-only account cannot make any change', a_view_only_account_cannot_make_any_change),
    ('a view-only account cannot open the admin pages', a_view_only_account_cannot_open_the_admin_pages),
    ('every page sends the browser protections', every_page_sends_the_browser_protections),
    ('the session cookie is HttpOnly and SameSite', the_session_cookie_is_httponly_and_samesite),
    ('signing in gives a new session', signing_in_gives_a_new_session),
    ('typed text is escaped everywhere it is shown', typed_text_is_escaped_everywhere_it_is_shown),
    ('the logo is only ever served as a PNG', the_logo_is_only_ever_served_as_a_png),
    ('no API answer holds a secret', no_api_answer_holds_a_secret),
    ('only the Owner can change a directory administrator', only_the_owner_can_change_a_directory_administrator),
    ('an AD admin group is off limits too', an_ad_admin_group_is_off_limits_too),
    ('the administrator check fails closed', the_check_fails_closed),
    ('the Owner can still change an administrator', the_owner_can_still_change_an_administrator),
    ('AD certificates are checked once turned on', ad_certificates_are_checked_once_turned_on),
    ('every email checks the mail server certificate', every_email_checks_the_mail_server_certificate),
    ('a new password signs out every other session', a_new_password_signs_out_every_other_session),
    ("an administrator's change signs the account out everywhere", an_administrator_change_signs_the_account_out),
    ('a session ends after 12 hours and belongs to one account', a_session_ends_after_twelve_hours_and_belongs_to_one_account),
    ('signing in and out need the form token', signing_in_and_out_need_the_form_token),
    ('wrong passwords sent at once are all counted', wrong_passwords_sent_at_once_are_all_counted),
    ('big requests are refused and nothing is cached', big_requests_are_refused_and_nothing_is_cached),
    ('an edit never removes memberships it did not mention', an_edit_never_removes_memberships_it_did_not_mention),
    ('every refusal says why, in the same words on every route', every_refusal_says_why_in_the_same_words_on_every_route),
    ('an alias or ID is checked as the account it names', an_alias_or_id_is_checked_as_the_account_it_names),
    ('a group that syncs to a protected AD group is refused', a_group_that_syncs_to_a_protected_ad_group_is_refused),
    ('an AD search that fails never reads as "not an admin"', an_ad_search_that_fails_never_reads_as_not_an_admin),
    ('the sync leaves protected AD groups alone', the_sync_leaves_protected_ad_groups_alone),
    ('the sync never deletes a protected AD account', the_sync_never_deletes_a_protected_ad_account),
    ('the sync asks AD again just before a delete', the_sync_asks_ad_again_just_before_a_delete),
    ('an address shared by two AD accounts is never deleted', an_address_shared_by_two_ad_accounts_is_never_deleted),
    ('every sync destination of a Google connection is checked', every_sync_destination_is_checked),
    ('the older routes follow their own Google connection', the_older_routes_follow_their_own_google_connection),
]
T.finish(T.run(steps), len(steps), env.tmp)
