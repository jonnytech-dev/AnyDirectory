"""
app.py
======
AnyDirectory's main Flask application: sign-in, settings, and the original
JSON API (/api/users, /api/groups, /api/sync...). The Overview, Directory,
Integrations and Activity pages and their API live in blueprints/.
"""

from flask import Flask, render_template, request, jsonify, redirect, url_for, session, make_response, abort, send_file
from config import Config, APP_ROOT
from database import db, init_db, Admin, Role, AuditLog, SyncStatus, IgnoredSyncItem, AppSettings, SyncRule
from auth import (login_required, permission_required, login_user, set_session, logout_user, logout_token_valid,
                  get_current_user, get_client_ip, complete_login, start_pending_login,
                  get_pending_admin, clear_pending_login, csrf_token, csrf_valid)
import twofa
import loginlock
import serial
import permissions
import passwords
import mode
import connection_test
from sqlalchemy.exc import IntegrityError
from functools import wraps
from gws_connector import get_gws_connector
from ad_connector import get_ad_connector, friendly_ad_error
import integrations
import sync_service
import directory_service as ds
import paths
from datetime import datetime
import json
import secrets
import os
import re

# Initialize Flask app with explicit paths (works from any directory)
app = Flask(
    __name__,
    template_folder=str(APP_ROOT / 'templates'),
    static_folder=str(APP_ROOT / 'static')
)
app.config.from_object(Config)

# Product name shown in the page titles, header, and footer. Change it
# here and every page updates.
APP_NAME = 'AnyDirectory'

@app.context_processor
def inject_app_name():
    return {'app_name': APP_NAME}

@app.context_processor
def inject_brand():
    """The organization's logo and name (Settings > Branding), for the sign-in pages and the header"""
    import branding
    return {'brand': branding.get()}

@app.route('/branding/logo', methods=['GET'])
def public_brand_logo():
    """The logo only. Public on purpose: the sign-in page shows it before anyone has signed in."""
    import branding
    if not branding.has_logo():
        abort(404)
    response = send_file(branding.LOGO_FILE, mimetype='image/png', max_age=3600)
    response.headers['X-Content-Type-Options'] = 'nosniff'
    return response

# ---------------------------------------------------------------- security headers
# Every admin page and API answer carries them. Scripts run only from /static or
# from an inline <script> holding this request's nonce; nothing is framed.
def csp_nonce():
    from flask import g
    if not getattr(g, 'csp_nonce', None):
        g.csp_nonce = secrets.token_urlsafe(16)
    return g.csp_nonce


@app.context_processor
def inject_csp_nonce():
    return {'csp_nonce': csp_nonce}


@app.after_request
def security_headers(response):
    h = response.headers
    h.setdefault('Content-Security-Policy',
                 "default-src 'self'; "
                 f"script-src 'self' 'nonce-{csp_nonce()}'; "
                 "style-src 'self' 'unsafe-inline'; "          # style="" attributes only; no inline scripts
                 "img-src 'self' data:; font-src 'self'; connect-src 'self'; "
                 "object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
    h.setdefault('X-Frame-Options', 'DENY')
    h.setdefault('X-Content-Type-Options', 'nosniff')
    h.setdefault('Referrer-Policy', 'same-origin')
    h.setdefault('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=()')
    h.setdefault('Cross-Origin-Opener-Policy', 'same-origin')
    if request.is_secure:
        h.setdefault('Strict-Transport-Security', 'max-age=31536000')
    # Pages and API answers hold directory data: never keep them in a browser or
    # proxy cache. Style sheets, scripts, icons and the logo keep their own rules.
    if request.endpoint != 'static' and 'Cache-Control' not in h:
        h['Cache-Control'] = 'no-store'
    return response


@app.after_request
def fresh_after_writes(response):
    """After any change through the API or a settings form, short-lived answers are read again (integrations.changed)"""
    if request.method in ('POST', 'PUT', 'PATCH', 'DELETE') and response.status_code < 400 \
            and (request.path.startswith('/api/') or request.path.startswith('/settings/')):
        integrations.changed()
    return response


def _json_object():
    """The request's JSON body when it is an object, else {} (a list, a number or broken JSON is not a crash)"""
    data = request.get_json(silent=True)
    return data if isinstance(data, dict) else {}


def _int_arg(name, default, low, high):
    """A whole number from the query string, kept between low and high (bad input gives the default)"""
    try:
        value = int(request.args.get(name, default))
    except (TypeError, ValueError, OverflowError):
        value = default
    return max(low, min(high, value))


def _server_error(e):
    """The details go to the server console; the browser gets a plain message (no hosts, addresses or SQL)"""
    import traceback
    traceback.print_exception(type(e), e, e.__traceback__)
    return jsonify({'error': 'Something went wrong on the server. The details are in the server log.'}), 500


def _api_error(status, message):
    """JSON for the API (the pages' scripts read it), the usual short page for everything else"""
    def handler(e):
        if request.path.startswith('/api/'):
            return jsonify({'error': message}), status
        if status == 413 and request.path == '/settings/branding':
            return redirect(url_for('settings_branding', notice='logo_too_big'))
        return e
    return handler


for _status, _message in ((400, 'The request was not understood.'),
                          (405, 'That action is not allowed here.'),
                          (413, 'That request is too large. A logo must be under 2 MB.'),
                          (415, 'Send the request as JSON.')):
    app.register_error_handler(_status, _api_error(_status, _message))


@app.context_processor
def inject_mode():
    """Lets every page show the Demo banner"""
    return {'demo_mode': mode.is_demo()}

@app.context_processor
def inject_csrf_token():
    """Lets forms write {{ csrf_token() }} (see auth.py)"""
    return {'csrf_token': csrf_token}

@app.context_processor
def inject_capabilities():
    """What the signed-in person may do, for the nav tabs and page buttons"""
    user = get_current_user() if 'user_id' in session else None
    return {'caps': permissions.capabilities(user), 'perm': permissions}

@app.context_processor
def inject_asset_version():
    """
    Lets templates write style.css?v=<number>. The number is the file's
    last-changed time, so when style.css changes the browser sees a new
    address and downloads the new file instead of showing its old copy.
    """
    def asset_version(filename):
        try:
            return int(os.path.getmtime(os.path.join(app.static_folder, filename)))
        except OSError:
            return 0
    return {'asset_version': asset_version}

# Initialize database
db.init_app(app)
with app.app_context():
    init_db(app)

# ============================================================
#   DIRECTORY CACHE
# ============================================================
# See directory_cache.py for how this works. In short: users, groups,
# and group membership are fetched from Google once and reused by the
# Users table, the Groups table, and every Edit modal. After any change
# made through this app, the matching directory_cache.* call below
# updates the cache in place (rather than re-reading Google's lists,
# which can lag for a few seconds after a change).
directory_cache = integrations.legacy_gws_cache()     # shared with the Directory page

def get_directory_cache():
    """Current users / groups / group_members_map (rebuilt only if empty or expired)."""
    return directory_cache.snapshot()

# ============================================================
#   CSRF FOR THE JSON API
# ============================================================
# Forms carry csrf_token (auth.csrf_valid). The JSON API's writes must carry
# the same per-session token in an X-CSRF-Token header, which the pages read
# from <meta name="csrf-token">. Another site cannot read that token, so it
# cannot make a signed-in browser change anything. Reads (GET) are not checked.
@app.before_request
def pick_up_new_settings():
    """`python setup_secrets.py --live` takes effect on the next request, no restart."""
    import config
    if config.reload_if_changed():
        integrations.invalidate_caches(provisional=False)
    return None


@app.before_request
def check_api_csrf():
    if not request.path.startswith('/api/') or request.method in ('GET', 'HEAD', 'OPTIONS'):
        return None
    if 'user_id' not in session:
        return None                     # login_required answers (sign in again)
    import hmac
    sent = request.headers.get('X-CSRF-Token', '')
    if not sent or not hmac.compare_digest(session.get('_csrf', ''), sent):
        return jsonify({'error': 'This page is out of date. Reload it and try again.'}), 403
    return None


# Error handlers
@app.errorhandler(404)
def not_found(e):
    return jsonify({'error': 'Not found'}), 404

@app.errorhandler(500)
def internal_error(e):
    return jsonify({'error': 'Internal server error'}), 500

# =====================================================================
# AUTHENTICATION ROUTES
# =====================================================================

@app.route('/healthz', methods=['GET'])
def healthz():
    """Liveness for Docker and load balancers: answers only "ok", needs no sign-in, reveals nothing else"""
    try:
        db.session.execute(db.text('SELECT 1'))
    except Exception:
        return jsonify({'status': 'error'}), 503
    return jsonify({'status': 'ok'})


@app.route('/', methods=['GET'])
def index():
    """Redirect to the overview if signed in, else to sign-in"""
    if get_current_user():
        return redirect(url_for('pages.overview'))
    return redirect(url_for('login'))

# =====================================================================
# LOGIN: password first, then two-step verification
# =====================================================================

# Wrong passwords for names that are not accounts (see loginlock.py)
unknown_names = loginlock.UnknownNames()

def _log(username, action, status, details=None):
    """One line in the audit log for a sign-in event"""
    AuditLog.log_action(
        admin_username=username,
        action=action,
        target='system',
        status=status,
        details=details,
        source=get_client_ip()
    )

def _no_store(response):
    """Pages that show secrets or recovery codes must never be kept in the browser's cache"""
    response.headers['Cache-Control'] = 'no-store, max-age=0'
    response.headers['Pragma'] = 'no-cache'
    return response

def _render_no_store(template, **context):
    return _no_store(make_response(render_template(template, **context)))

def _minutes(seconds):
    """Seconds rounded UP to whole minutes, for messages like 'try again in 5 minutes'"""
    return max(1, -(-int(seconds) // 60))

@app.route('/login', methods=['GET', 'POST'])
def login():
    """Step 1 of signing in: username and password"""
    if request.method == 'POST':
        if not csrf_valid():
            # The page was open too long, cookies are off, or another site sent the form
            return render_template('login.html', error='Your sign-in took too long. Please sign in again.'), 400
        username = request.form.get('username', '').strip()[:80]      # no username is longer
        password = request.form.get('password', '')[:256]

        # One attempt at a time per name, so parallel guesses are all counted (serial.py)
        with serial.one_at_a_time('login', username.lower()):
            # Real account or not, a name is locked after 5 wrong passwords, so the
            # page behaves the same either way and never reveals which names exist.
            account = Admin.query.filter_by(username=username).first()
            tracker = (lambda: loginlock.lock_seconds_left(account)) if account else (lambda: unknown_names.lock_seconds_left(username))
            locked_msg = lambda secs: f'Too many failed attempts. Try again in {_minutes(secs)} minute(s).'

            if tracker():
                _log(username, 'login', 'failed', {'reason': 'locked'})
                return render_template('login.html', error=locked_msg(tracker()))

            admin = login_user(username, password)

            if not admin:
                if account:
                    loginlock.register_failure(account)
                    db.session.commit()
                else:
                    unknown_names.register_failure(username)
                _log(username, 'login', 'failed', {'reason': 'Invalid credentials'})
                error = locked_msg(tracker()) if tracker() else 'Invalid username or password'
                return render_template('login.html', error=error)

            loginlock.register_success(admin)
            db.session.commit()

            # The password was right. Now the second step.
            if admin.two_factor_enabled:
                start_pending_login(admin, 'verify')
                _log(username, 'login_password', 'success', {'next': 'two-step code'})
                return redirect(url_for('login_verify'))

            # Not set up yet: they cannot get in until they finish it
            start_pending_login(admin, 'enroll')
            _log(username, 'login_password', 'success', {'next': 'two-step setup'})
            return redirect(url_for('login_setup'))

    error = 'Your sign-in took too long. Please sign in again.' if request.args.get('expired') else None
    return render_template('login.html', error=error)

@app.route('/login/verify', methods=['GET', 'POST'])
def login_verify():
    """Step 2 of signing in: the 6-digit code (or a recovery code)"""
    admin = get_pending_admin('verify')
    if not admin or not admin.two_factor_enabled:
        return redirect(url_for('login', expired=1))

    error = None
    show_recovery = False

    if request.method == 'POST':
        if not csrf_valid():
            return redirect(url_for('login', expired=1))

        recovery = request.form.get('recovery_code', '').strip()
        show_recovery = bool(recovery)
        # One code check at a time per account: parallel guesses are all counted, a code is used once (serial.py)
        with serial.one_at_a_time('2fa', admin.id):
            db.session.refresh(admin)        # counters and the last used code as they are now
            locked_for = twofa.lock_seconds_left(admin)

            if locked_for:
                error = f'Too many incorrect codes. Try again in {_minutes(locked_for)} minute(s).'
                _log(admin.username, 'login_2fa', 'failed', {'reason': 'locked'})
            else:
                if recovery:
                    ok = twofa.check_recovery_code(admin, recovery)
                    method = 'recovery code'
                else:
                    ok = twofa.check_code(admin, request.form.get('code', ''))
                    method = 'authenticator code'
                db.session.commit()

                if ok:
                    complete_login(admin)
                    _log(admin.username, 'login', 'success', {'two_step': method})
                    if recovery:
                        _log(admin.username, '2fa_recovery_used', 'success',
                             {'codes_left': twofa.recovery_codes_left(admin.recovery_codes)})
                        return redirect(url_for('settings_profile', notice='recovery_used'))
                    return redirect(url_for('pages.overview'))

                _log(admin.username, 'login_2fa', 'failed', {'method': method})
                if twofa.lock_seconds_left(admin):
                    error = f'Too many incorrect codes. This account is locked for {twofa.LOCK_MINUTES} minutes.'
                else:
                    error = 'That code is not correct. Please try again.'

    return _render_no_store('twofa_verify.html', error=error, show_recovery=show_recovery)

@app.route('/login/setup', methods=['GET', 'POST'])
def login_setup():
    """Required first-time setup of the authenticator app, as part of signing in"""
    admin = get_pending_admin('enroll')
    if not admin:
        return redirect(url_for('login', expired=1))

    error = None
    if request.method == 'POST':
        if not csrf_valid():
            return redirect(url_for('login', expired=1))

        codes = twofa.finish_pairing(admin, request.form.get('code', ''))
        if codes is not None:
            db.session.commit()
            complete_login(admin)
            _log(admin.username, '2fa_enrolled', 'success')
            _log(admin.username, 'login', 'success', {'two_step': 'set up just now'})
            return _render_recovery(codes, url_for('pages.overview'), 'Continue to the Overview')
        error = 'That code is not correct, or this setup expired. Check the current code in your app and try again.'

    secret = twofa.current_pairing_secret(admin)
    if not secret:
        secret = twofa.begin_pairing(admin)
        db.session.commit()
    return _render_setup(admin, secret, url_for('login_setup'),
                         url_for('login_cancel'), 'Back to sign in', error)

@app.route('/login/cancel', methods=['GET'])
def login_cancel():
    """Give up on the second step and go back to the password page"""
    clear_pending_login()
    return redirect(url_for('login'))

def _render_setup(admin, secret, form_action, cancel_url, cancel_label, error=None):
    uri = twofa.provisioning_uri(secret, admin.username, APP_NAME)
    return _render_no_store(
        'twofa_setup.html',
        qr_svg=twofa.qr_svg(uri),
        manual_key=twofa.format_key(secret),
        form_action=form_action,
        cancel_url=cancel_url,
        cancel_label=cancel_label,
        error=error
    )

def _render_recovery(codes, next_url, next_label):
    return _render_no_store('twofa_recovery.html', codes=codes, next_url=next_url, next_label=next_label)

@app.route('/logout', methods=['GET'])
@login_required
def logout():
    """Logout user"""
    user = get_current_user()
    if not logout_token_valid():
        return redirect(url_for('pages.overview'))      # a link from another site: stay signed in
    AuditLog.log_action(
        admin_username=user.username,
        action='logout',
        target='system',
        status='success',
        source=get_client_ip()
    )
    logout_user()
    return redirect(url_for('login'))

# =====================================================================
# DASHBOARD ROUTES
# =====================================================================

@app.route('/dashboard', methods=['GET'])
@login_required
def dashboard():
    """The old address of the home page. It shows the Overview."""
    from blueprints.pages import render_overview
    return render_overview()

@app.route('/how-it-works', methods=['GET'])
@login_required
def how_it_works():
    """Plain-language guide to how the app works (logged-in users only)"""
    user = get_current_user()
    return render_template('how_it_works.html', user=user)

# =====================================================================
# SETTINGS: profile, accounts, and roles
# =====================================================================

NOTICES = {
    'logo_too_big': ('error', 'That file is too big. Use an image under 2 MB.'),
    'paired': ('success', 'Your new authenticator app is set up.'),
    'recovery_used': ('warning', 'You signed in with a recovery code. Each code works only once. '
                                 'Consider getting a fresh set below.'),
    'password_changed': ('success', 'Your password was changed.'),
    'created': ('success', 'Account created. They will set up two-step verification the first time they sign in.'),
    'updated': ('success', 'Changes saved.'),
    'password_reset': ('success', 'Password changed.'),
    'twofa_reset': ('success', 'Two-step verification was reset. They will set it up again at their next sign-in.'),
    'deactivated': ('success', 'Account deactivated. They can no longer sign in.'),
    'reactivated': ('success', 'Account reactivated.'),
    'deleted': ('success', 'Account deleted.'),
    'role_created': ('success', 'Role created.'),
    'role_updated': ('success', 'Role saved. Everyone in it now has the new permissions.'),
    'role_deleted': ('success', 'Role deleted.'),
    'details_saved': ('success', 'Your details were saved.'),
    'unlocked': ('success', 'Account unlocked.'),
    'ignore_note_saved': ('success', 'Note saved.'),
    'ignore_removed': ('success', 'Removed from the ignore list. The next sync will treat it like anything else.'),
    'now_live': ('success', 'Live mode is on. The app now reads and changes your real Google Workspace and Active Directory.'),
    'now_demo': ('success', 'Demo mode is on. The app uses sample data again and cannot change anything real.'),
    'demo_reset': ('success', 'Sample data was reset.'),
    'branding_saved': ('success', 'Branding saved. The password reset page, sign-in pages and top bar now use it.'),
    'logo_removed': ('success', 'Logo removed. The password reset page, sign-in pages and top bar show the AnyDirectory mark again.'),
}

USERNAME_PATTERN = re.compile(r'^[A-Za-z0-9._-]{3,40}$')
ROLE_NAME_PATTERN = re.compile(r'^[A-Za-z0-9][A-Za-z0-9 ._-]{1,58}$')
RESERVED_ROLE_NAMES = {'owner', 'admin', 'custom'}


def settings_access(rule):
    """Page guard: must be signed in AND pass rule(user), otherwise a 403 page"""
    def decorator(f):
        @wraps(f)
        def wrapped(*args, **kwargs):
            user = get_current_user()
            if not user:
                return redirect(url_for('login'))
            if not rule(user):
                abort(403)
            return f(*args, **kwargs)
        return wrapped
    return decorator


def _stepup_error(user):
    """Sensitive actions ask for the person's own current 6-digit code (web_common.stepup_error). An error message, or None."""
    from web_common import stepup_error
    return stepup_error(user)

def _looks_like_email(value):
    return len(value) <= 120 and re.match(r'^[^@\s]+@[^@\s]+\.[^@\s]+$', value) is not None


def _username_problem(new_name, user):
    """Why this person cannot take this username, or None if they can"""
    if not USERNAME_PATTERN.match(new_name):
        return 'Username must be 3 to 40 characters: letters, numbers, dots, dashes, underscores.'
    if Admin.query.filter(db.func.lower(Admin.username) == new_name.lower(), Admin.id != user.id).first():
        return 'That username is already taken.'
    try:
        former = {n.lower() for n in json.loads(user.former_usernames or '[]')}
    except ValueError:
        former = set()
    if new_name.lower() not in former and new_name.lower() != user.username.lower():
        # A name that appears in the activity history belongs to whoever used it. Taking it
        # would make their old entries look like yours. (Failed sign-in attempts do not count.)
        if AuditLog.query.filter(db.func.lower(AuditLog.admin_username) == new_name.lower(),
                                 AuditLog.status != 'failed').first():
            return 'That username appears in the activity history, so it cannot be reused. Pick another.'
    return None


def _parse_role_choice(value):
    """'admin', 'custom', or 'role:7'  ->  (kind, role_id), or (None, None) if it is not valid"""
    if value == 'admin':
        return permissions.ADMIN, None
    if value == 'custom':
        return permissions.CUSTOM, None
    if value and value.startswith('role:') and value[5:].isdigit():
        role = db.session.get(Role, int(value[5:]))
        if role:
            return permissions.NAMED, role.id
    return None, None


def _choice_of(account):
    return f'role:{account.role_id}' if account.role == permissions.NAMED else account.role


def _role_choices(user):
    """The roles this person may give to an account: [(value, label), ...]"""
    choices = []
    if permissions.can_create_account(user, permissions.ADMIN):
        choices.append(('admin', 'Admin'))
    if permissions.can_create_account(user, permissions.CUSTOM):
        choices.append(('custom', 'Custom (pick permissions)'))
        choices += [(f'role:{r.id}', r.name) for r in Role.query.order_by(Role.name).all()]
    return choices


# ---------------------------------------------------------------- profile
@app.route('/settings', methods=['GET'])
@login_required
def settings():
    return redirect(url_for('settings_profile'))

@app.route('/account', methods=['GET'])
@login_required
def account():
    """The old address of the Account page. It is now Settings, Profile."""
    return redirect(url_for('settings_profile'))

def _profile_page(user, **extra):
    return render_template(
        'settings_profile.html',
        user=user,
        tab='profile',
        my_permissions=permissions.clean(permissions.permission_set(user)),
        recovery_left=twofa.recovery_codes_left(user.recovery_codes),
        notice=NOTICES.get(request.args.get('notice')),
        **extra
    )

@app.route('/settings/profile', methods=['GET'])
@login_required
def settings_profile():
    return _profile_page(get_current_user())

@app.route('/settings/profile/password', methods=['POST'])
@login_required
def settings_profile_password():
    """Change your own password (asks for the current one)"""
    user = get_current_user()
    if not csrf_valid():
        abort(400)
    locked_for = loginlock.lock_seconds_left(user)
    if locked_for:
        return _profile_page(user, password_error=f'Too many wrong attempts. Try again in {_minutes(locked_for)} minute(s).')
    if not user.check_password(request.form.get('current_password', '')):
        loginlock.register_failure(user)
        db.session.commit()
        _log(user.username, 'password_change', 'failed', {'reason': 'wrong current password'})
        return _profile_page(user, password_error='Your current password is not correct.')
    loginlock.register_success(user)
    new, confirm = request.form.get('new_password', ''), request.form.get('confirm_password', '')
    error = passwords.check_new_password(new, confirm, user.username)
    if not error and user.check_password(new):
        error = 'The new password must be different from the current one.'
    if error:
        return _profile_page(user, password_error=error)
    user.set_password(new)           # signs out every other session of this account
    db.session.commit()
    set_session(user)                # this one stays signed in
    _log(user.username, 'password_change', 'success')
    return redirect(url_for('settings_profile', notice='password_changed'))

@app.route('/settings/profile/details', methods=['POST'])
@login_required
def settings_profile_details():
    """Change your own username and email (asks for your current password)"""
    user = get_current_user()
    if not csrf_valid():
        abort(400)
    new_name = request.form.get('username', '').strip()
    new_email = request.form.get('email', '').strip()
    name_changed = new_name != user.username
    email_changed = (new_email or None) != (user.email or None)

    def fail(message):
        return _profile_page(user, details_error=message, details_form=request.form)

    if not name_changed and not email_changed:
        return fail('Nothing to change.')
    # Mistakes in the form are reported before the password is checked, so they never count as wrong passwords
    if name_changed:
        problem = _username_problem(new_name, user)
        if problem:
            return fail(problem)
    if email_changed and new_email and not _looks_like_email(new_email):
        return fail('That email address does not look right.')

    locked_for = loginlock.lock_seconds_left(user)
    if locked_for:
        return fail(f'Too many wrong attempts. Try again in {_minutes(locked_for)} minute(s).')
    if not user.check_password(request.form.get('current_password', '')):
        loginlock.register_failure(user)
        db.session.commit()
        _log(user.username, 'profile_change', 'failed', {'reason': 'wrong current password'})
        return fail('Your current password is not correct.')
    loginlock.register_success(user)

    old_name, old_email = user.username, user.email
    if name_changed:
        _log(old_name, 'username_changed', 'success', {'from': old_name, 'to': new_name})    # logged under the old name, then the name changes
        try:
            former = json.loads(user.former_usernames or '[]')
        except ValueError:
            former = []
        if old_name not in former:
            former.append(old_name)
        user.former_usernames = json.dumps(former)
        user.username = new_name
    if email_changed:
        user.email = new_email or None
        _log(user.username, 'email_changed', 'success', {'from': old_email, 'to': user.email})
    try:
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        return fail('That username is already taken.')
    return redirect(url_for('settings_profile', notice='details_saved'))

@app.route('/settings/profile/2fa/pair', methods=['POST'])
@login_required
def settings_profile_2fa_pair():
    """Start setting up a new authenticator app"""
    user = get_current_user()
    if not csrf_valid():
        abort(400)
    error = _stepup_error(user)
    if error:
        return _profile_page(user, twofa_error=error)
    secret = twofa.begin_pairing(user)
    db.session.commit()
    return _render_setup(user, secret, url_for('settings_profile_2fa_pair_confirm'),
                         url_for('settings_profile'), 'Cancel')

@app.route('/settings/profile/2fa/pair/confirm', methods=['POST'])
@login_required
def settings_profile_2fa_pair_confirm():
    """Finish setting up the authenticator app with its first code"""
    user = get_current_user()
    if not csrf_valid():
        abort(400)
    codes = twofa.finish_pairing(user, request.form.get('code', ''))
    if codes is None:
        secret = twofa.current_pairing_secret(user)
        if not secret:
            return redirect(url_for('settings_profile'))
        return _render_setup(user, secret, url_for('settings_profile_2fa_pair_confirm'),
                             url_for('settings_profile'), 'Cancel',
                             'That code is not correct. Check the current code in your app and try again.')
    db.session.commit()
    set_session(user)                # the old device's other sessions ended; this one stays signed in
    _log(user.username, '2fa_device_changed', 'success')
    if codes:
        return _render_recovery(codes, url_for('settings_profile'), 'Back to settings')
    return redirect(url_for('settings_profile', notice='paired'))

@app.route('/settings/profile/2fa/recovery-codes', methods=['POST'])
@login_required
def settings_profile_2fa_recovery_codes():
    """Replace the recovery codes with a fresh set (the old ones stop working)"""
    user = get_current_user()
    if not csrf_valid():
        abort(400)
    error = _stepup_error(user)
    if error:
        return _profile_page(user, twofa_error=error)
    codes = twofa.regenerate_recovery_codes(user)
    db.session.commit()
    _log(user.username, '2fa_recovery_regenerated', 'success')
    return _render_recovery(codes, url_for('settings_profile'), 'Back to settings')


# ---------------------------------------------------------------- accounts
def _target_or_404(user, account_id):
    target = db.session.get(Admin, account_id)
    if not target or not permissions.can_view_account(user, target):
        abort(404)
    return target

@app.route('/settings/accounts', methods=['GET'])
@settings_access(permissions.can_see_accounts_tab)
def settings_accounts():
    user = get_current_user()
    everyone = Admin.query.order_by(Admin.created_at, Admin.id).all()
    return render_template(
        'settings_accounts.html', user=user, tab='accounts',
        accounts=permissions.visible_accounts(user, everyone),
        notice=NOTICES.get(request.args.get('notice')),
    )

def _account_form_page(user, form=None, error=None):
    return render_template(
        'settings_account_form.html', user=user, tab='accounts', form=form or {}, error=error,
        role_choices=_role_choices(user),
        selected_perms=set((form or {}).getlist('perm')) if form else set(),
    )

@app.route('/settings/accounts/new', methods=['GET', 'POST'])
@settings_access(lambda u: permissions.can_create_account(u, permissions.ADMIN)
                 or permissions.can_create_account(u, permissions.CUSTOM))
def settings_account_new():
    user = get_current_user()
    if request.method == 'GET':
        return _account_form_page(user)
    if not csrf_valid():
        abort(400)

    form = request.form
    kind, role_id = _parse_role_choice(form.get('role_choice', ''))
    if kind is None:
        return _account_form_page(user, form, 'Choose a role.')
    if not permissions.can_create_account(user, kind):
        abort(403)

    username = form.get('username', '').strip()
    email = form.get('email', '').strip()
    display_name = form.get('display_name', '').strip()[:120] or None
    if not USERNAME_PATTERN.match(username):
        return _account_form_page(user, form, 'Username must be 3 to 40 characters: letters, numbers, dots, dashes, underscores.')
    if Admin.query.filter(db.func.lower(Admin.username) == username.lower()).first():
        return _account_form_page(user, form, 'That username is already taken.')
    if email and not _looks_like_email(email):
        return _account_form_page(user, form, 'That email address does not look right.')

    perms = []
    if kind == permissions.CUSTOM:
        perms = permissions.clean(form.getlist('perm'))
    elif kind == permissions.NAMED:
        perms = db.session.get(Role, role_id).permission_list()
    if not permissions.can_grant(user, perms):
        abort(403)

    can_admins = can_staff = False
    if kind == permissions.ADMIN and permissions.can_set_admin_flags(user):
        can_admins = form.get('can_manage_admins') == '1'
        can_staff = form.get('can_manage_staff') == '1'

    error = passwords.check_new_password(form.get('password', ''), form.get('confirm_password', ''), username)
    if error:
        return _account_form_page(user, form, error)

    error = _stepup_error(user)
    if error:
        return _account_form_page(user, form, error)

    account_new = Admin(
        username=username, email=email or None, display_name=display_name, role=kind, role_id=role_id,
        custom_permissions=json.dumps(perms) if kind == permissions.CUSTOM else None,
        can_manage_admins=can_admins, can_manage_staff=can_staff,
        is_active=True, created_by=user.username,
    )
    account_new.set_password(form.get('password', ''))
    db.session.add(account_new)
    try:
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        return _account_form_page(user, form, 'That username is already taken.')
    _log(user.username, 'account_created', 'success', {
        'username': username, 'role': account_new.role_label, 'permissions': perms,
        'can_manage_admins': can_admins, 'can_manage_staff': can_staff})
    return redirect(url_for('settings_account_detail', account_id=account_new.id, notice='created'))

def _detail_page(user, target, **extra):
    return render_template(
        'settings_account_detail.html', user=user, target=target, tab='accounts',
        can_edit=permissions.can_edit_account(user, target),
        role_choices=_role_choices(user),
        current_choice=_choice_of(target),
        target_perms=set(permissions.clean(target.assigned_permissions())) if target.role == permissions.CUSTOM else set(),
        target_permission_list=permissions.clean(permissions.permission_set(target)),
        recovery_left=twofa.recovery_codes_left(target.recovery_codes),
        notice=NOTICES.get(request.args.get('notice')),
        **extra
    )

@app.route('/settings/accounts/<int:account_id>', methods=['GET'])
@settings_access(permissions.can_see_accounts_tab)
def settings_account_detail(account_id):
    user = get_current_user()
    return _detail_page(user, _target_or_404(user, account_id))

@app.route('/settings/accounts/<int:account_id>/edit', methods=['POST'])
@settings_access(permissions.can_see_accounts_tab)
def settings_account_edit(account_id):
    """Change name, email, role, permissions, and the admin switches"""
    user = get_current_user()
    target = _target_or_404(user, account_id)
    if not csrf_valid():
        abort(400)
    if not permissions.can_edit_account(user, target):
        abort(403)

    form = request.form
    email = form.get('email', '').strip()
    if email and not _looks_like_email(email):
        return _detail_page(user, target, edit_error='That email address does not look right.')
    kind, role_id = _parse_role_choice(form.get('role_choice', _choice_of(target)))
    if kind is None:
        return _detail_page(user, target, edit_error='Choose a role.')

    was_named = target.role == permissions.NAMED
    kind_changed = (kind, role_id) != (target.role, target.role_id if was_named else None)
    new_perms = permissions.clean(form.getlist('perm')) if kind == permissions.CUSTOM else []
    old_perms = permissions.clean(target.assigned_permissions()) if target.role == permissions.CUSTOM else []
    perms_changed = kind == permissions.CUSTOM and new_perms != old_perms

    if kind == permissions.ADMIN and permissions.can_set_admin_flags(user):
        can_admins = form.get('can_manage_admins') == '1'
        can_staff = form.get('can_manage_staff') == '1'
    elif kind == permissions.ADMIN and not kind_changed:
        can_admins, can_staff = bool(target.can_manage_admins), bool(target.can_manage_staff)
    else:
        can_admins = can_staff = False
    flags_changed = (can_admins, can_staff) != (bool(target.can_manage_admins), bool(target.can_manage_staff))

    if kind_changed and not permissions.can_change_kind(user, target, kind):
        abort(403)
    if perms_changed and not permissions.can_grant(user, new_perms):
        abort(403)
    if kind == permissions.NAMED and kind_changed and not permissions.can_grant(
            user, db.session.get(Role, role_id).permission_list()):
        abort(403)

    sensitive = kind_changed or perms_changed or flags_changed
    if sensitive:
        error = _stepup_error(user)
        if error:
            return _detail_page(user, target, edit_error=error)

    target.display_name = form.get('display_name', '').strip()[:120] or None
    target.email = email or None
    if sensitive:
        target.role = kind
        target.role_id = role_id if kind == permissions.NAMED else None
        target.custom_permissions = json.dumps(new_perms) if kind == permissions.CUSTOM else None
        target.can_manage_admins = can_admins
        target.can_manage_staff = can_staff
    db.session.commit()
    _log(user.username, 'account_edited', 'success', {
        'account': target.username, 'role': target.role_label,
        'permissions': new_perms if kind == permissions.CUSTOM else None,
        'can_manage_admins': can_admins, 'can_manage_staff': can_staff,
        'role_or_permissions_changed': sensitive})
    return redirect(url_for('settings_account_detail', account_id=target.id, notice='updated'))

def _account_action(account_id):
    """The checks every account action shares. Returns (user, target)."""
    user = get_current_user()
    target = _target_or_404(user, account_id)
    if not csrf_valid():
        abort(400)
    if not permissions.can_edit_account(user, target):
        abort(403)
    return user, target

@app.route('/settings/accounts/<int:account_id>/password', methods=['POST'])
@settings_access(permissions.can_see_accounts_tab)
def settings_account_password(account_id):
    """Set a new password for someone else (they can change it themselves afterwards)"""
    user, target = _account_action(account_id)
    error = passwords.check_new_password(request.form.get('password', ''), request.form.get('confirm_password', ''), target.username)
    error = error or _stepup_error(user)
    if error:
        return _detail_page(user, target, password_error=error)
    target.set_password(request.form.get('password', ''))
    db.session.commit()
    _log(user.username, 'account_password_reset', 'success', {'account': target.username})
    return redirect(url_for('settings_account_detail', account_id=target.id, notice='password_reset'))

@app.route('/settings/accounts/<int:account_id>/unlock', methods=['POST'])
@settings_access(permissions.can_see_accounts_tab)
def settings_account_unlock(account_id):
    """End a lock caused by wrong passwords or codes, without waiting 15 minutes"""
    user, target = _account_action(account_id)
    error = _stepup_error(user)
    if error:
        return _detail_page(user, target, danger_error=error)
    loginlock.unlock(target)
    db.session.commit()
    _log(user.username, 'account_unlocked', 'success', {'account': target.username})
    return redirect(url_for('settings_account_detail', account_id=target.id, notice='unlocked'))

@app.route('/settings/accounts/<int:account_id>/reset-2fa', methods=['POST'])
@settings_access(permissions.can_see_accounts_tab)
def settings_account_reset_2fa(account_id):
    """Clear their two-step verification. They must set it up again at their next sign-in."""
    user, target = _account_action(account_id)
    error = _stepup_error(user)
    if error:
        return _detail_page(user, target, danger_error=error)
    twofa.reset(target)
    db.session.commit()
    _log(user.username, 'account_2fa_reset', 'success', {'account': target.username})
    return redirect(url_for('settings_account_detail', account_id=target.id, notice='twofa_reset'))

@app.route('/settings/accounts/<int:account_id>/active', methods=['POST'])
@settings_access(permissions.can_see_accounts_tab)
def settings_account_active(account_id):
    """Deactivate (they cannot sign in) or reactivate"""
    user, target = _account_action(account_id)
    activate = request.form.get('active') == '1'
    error = _stepup_error(user)
    if error:
        return _detail_page(user, target, danger_error=error)
    target.is_active = activate
    target.end_sessions()            # a session from before a deactivation never comes back on reactivation
    db.session.commit()
    _log(user.username, 'account_reactivated' if activate else 'account_deactivated', 'success', {'account': target.username})
    return redirect(url_for('settings_account_detail', account_id=target.id,
                            notice='reactivated' if activate else 'deactivated'))

@app.route('/settings/accounts/<int:account_id>/delete', methods=['POST'])
@settings_access(permissions.can_see_accounts_tab)
def settings_account_delete(account_id):
    """Delete the account for good"""
    user, target = _account_action(account_id)
    error = _stepup_error(user)
    if error:
        return _detail_page(user, target, danger_error=error)
    name = target.username
    db.session.delete(target)
    db.session.commit()
    _log(user.username, 'account_deleted', 'success', {'account': name})
    return redirect(url_for('settings_accounts', notice='deleted'))


# ---------------------------------------------------------------- roles
def _role_form_page(user, role=None, form=None, error=None):
    selected = set(form.getlist('perm')) if form else set(role.permission_list() if role else [])
    return render_template(
        'settings_role_form.html', user=user, tab='roles', role=role, form=form or {}, error=error,
        selected_perms=selected,
        members=Admin.query.filter_by(role=permissions.NAMED, role_id=role.id).order_by(Admin.username).all() if role else [],
    )

def _check_role_form(user, role=None):
    """Validates the role form. Returns (name, perms, error)."""
    name = request.form.get('name', '').strip()
    perms = permissions.clean(request.form.getlist('perm'))
    if not ROLE_NAME_PATTERN.match(name):
        return name, perms, 'Give the role a name of 2 to 60 characters (letters, numbers, spaces, dots, dashes).'
    if name.lower() in RESERVED_ROLE_NAMES:
        return name, perms, 'That name is reserved. Pick another.'
    clash = Role.query.filter(db.func.lower(Role.name) == name.lower()).first()
    if clash and (not role or clash.id != role.id):
        return name, perms, 'A role with that name already exists.'
    if not permissions.can_grant(user, perms):
        abort(403)
    return name, perms, None

@app.route('/settings/roles', methods=['GET'])
@settings_access(permissions.can_manage_roles)
def settings_roles():
    user = get_current_user()
    return render_template(
        'settings_roles.html', user=user, tab='roles',
        roles=Role.query.order_by(Role.name).all(),
        notice=NOTICES.get(request.args.get('notice')),
    )

@app.route('/settings/roles/new', methods=['GET', 'POST'])
@settings_access(permissions.can_manage_roles)
def settings_role_new():
    user = get_current_user()
    if request.method == 'GET':
        return _role_form_page(user)
    if not csrf_valid():
        abort(400)
    name, perms, error = _check_role_form(user)
    error = error or _stepup_error(user)
    if error:
        return _role_form_page(user, form=request.form, error=error)
    role = Role(name=name, permissions=json.dumps(perms), created_by=user.username)
    db.session.add(role)
    db.session.commit()
    _log(user.username, 'role_created', 'success', {'role': name, 'permissions': perms})
    return redirect(url_for('settings_roles', notice='role_created'))

@app.route('/settings/roles/<int:role_id>', methods=['GET', 'POST'])
@settings_access(permissions.can_manage_roles)
def settings_role_edit(role_id):
    user = get_current_user()
    role = db.session.get(Role, role_id) or abort(404)
    if request.method == 'GET':
        return _role_form_page(user, role=role)
    if not csrf_valid():
        abort(400)
    name, perms, error = _check_role_form(user, role)
    error = error or _stepup_error(user)
    if error:
        return _role_form_page(user, role=role, form=request.form, error=error)
    role.name, role.permissions = name, json.dumps(perms)
    db.session.commit()
    _log(user.username, 'role_edited', 'success', {'role': name, 'permissions': perms, 'accounts_affected': role.member_count()})
    return redirect(url_for('settings_roles', notice='role_updated'))

@app.route('/settings/roles/<int:role_id>/delete', methods=['POST'])
@settings_access(permissions.can_manage_roles)
def settings_role_delete(role_id):
    user = get_current_user()
    role = db.session.get(Role, role_id) or abort(404)
    if not csrf_valid():
        abort(400)
    in_use = role.member_count()
    if in_use:
        return _role_form_page(user, role=role, error=f'{in_use} account(s) still use this role. Move them to another role first.')
    error = _stepup_error(user)
    if error:
        return _role_form_page(user, role=role, error=error)
    name = role.name
    db.session.delete(role)
    db.session.commit()
    _log(user.username, 'role_deleted', 'success', {'role': name})
    return redirect(url_for('settings_roles', notice='role_deleted'))

# =====================================================================
# CONNECTION MODE (Demo / Live), shown at the top of the Integrations page
# =====================================================================

def _connection_page(user, error=None, results=None, status=200):
    """The Integrations page with the Demo / Live panel's message or check results."""
    from blueprints.pages import render_integrations
    return render_integrations(mode_error=error, mode_results=results), status

# ---------------------------------------------------------------- ignore list
@app.route('/settings/ignored', methods=['GET'])
@settings_access(permissions.can_see_ignored)
def settings_ignored():
    user = get_current_user()
    return render_template(
        'settings_ignored.html', user=user, tab='ignored',
        items=IgnoredSyncItem.get_all_ignored(all_rules=True), rule_count=SyncRule.query.count(),
        notice=NOTICES.get(request.args.get('notice')),
    )


def _ignored_rule_from_form():
    """The sync rule an Ignore list form names (the default rule when it names none). None = not a real rule."""
    raw = request.form.get('rule_id', '')
    if not raw:
        return SyncRule.default_id()
    try:
        rule = db.session.get(SyncRule, int(raw))
    except ValueError:
        return None
    return rule.id if rule else None

@app.route('/settings/ignored/remove', methods=['POST'])
@settings_access(permissions.can_edit_ignored)
def settings_ignored_remove():
    """Take one item off the ignore list (the sync will treat it like any other item again)"""
    user = get_current_user()
    if not csrf_valid():
        abort(400)
    item_type = request.form.get('type', '')
    identifier = request.form.get('identifier', '')
    rule_id = _ignored_rule_from_form()
    if item_type not in ('user', 'group', 'ou') or not identifier or rule_id is None:
        abort(400)
    IgnoredSyncItem.remove_ignored_item(item_type, identifier, rule_id=rule_id)
    AuditLog.log_action(
        admin_username=user.username,
        action='remove_ignored_item',
        target=f'{item_type}:{identifier}',
        status='success',
        details={'from': 'ignore list page'},
        source=get_client_ip(), rule_id=rule_id
    )
    return redirect(url_for('settings_ignored', notice='ignore_removed'))

@app.route('/settings/ignored/note', methods=['POST'])
@settings_access(permissions.can_edit_ignored)
def settings_ignored_note():
    """Add, change or clear the note saying why something is ignored"""
    user = get_current_user()
    if not csrf_valid():
        abort(400)
    item_type = request.form.get('type', '')
    identifier = request.form.get('identifier', '')
    rule_id = _ignored_rule_from_form()
    if item_type not in ('user', 'group', 'ou') or not identifier or rule_id is None:
        abort(400)
    try:
        saved = IgnoredSyncItem.set_note(item_type, identifier, request.form.get('note', ''), rule_id=rule_id)
    except ValueError as e:
        return render_template('settings_ignored.html', user=user, tab='ignored',
                               items=IgnoredSyncItem.get_all_ignored(all_rules=True), rule_count=SyncRule.query.count(),
                               notice=('error', str(e))), 400
    if not saved:
        abort(404)
    AuditLog.log_action(
        admin_username=user.username,
        action='edit_ignored_note',
        target=f'{item_type}:{identifier}',
        status='success',
        details={'note': IgnoredSyncItem.get_note(item_type, identifier, rule_id=rule_id)},
        source=get_client_ip()
    )
    return redirect(url_for('settings_ignored', notice='ignore_note_saved'))

# ------------------------------------------------------------------- branding
def _branding_page(user, error=None, status=200):
    import branding
    return render_template('settings_branding.html', user=user, tab='branding', brand=branding.get(),
                           notice=('error', error) if error else NOTICES.get(request.args.get('notice')),
                           max_mb=branding.MAX_UPLOAD_BYTES // (1024 * 1024),
                           max_name=branding.MAX_NAME_LENGTH), status


@app.route('/settings/branding', methods=['GET'])
@settings_access(permissions.can_manage_branding)
def settings_branding():
    return _branding_page(get_current_user())


@app.route('/settings/branding', methods=['POST'])
@settings_access(permissions.can_manage_branding)
def settings_branding_save():
    """Save the organization name and, if one was chosen, a new logo"""
    import branding
    user = get_current_user()
    if not csrf_valid():
        abort(400)
    upload = request.files.get('logo')
    raw = upload.read(branding.MAX_UPLOAD_BYTES + 1) if upload and upload.filename else b''
    try:
        if raw:
            branding.save_logo(raw)
        branding.save_org_name(request.form.get('org_name', ''))
    except ValueError as e:
        AuditLog.log_action(admin_username=user.username, action='save_branding', target='branding',
                            status='failed', details={'error': str(e)}, source=get_client_ip())
        return _branding_page(user, error=str(e), status=400)
    except ImportError as e:
        import traceback; traceback.print_exc()
        AuditLog.log_action(admin_username=user.username, action='save_branding', target='branding',
                            status='failed', details={'error': str(e)}, source=get_client_ip())
        return _branding_page(user, error='The image library (Pillow) is not installed on the server. Run "pip install -r requirements.txt" in the app\'s Python environment, then restart the app.', status=500)
    except OSError as e:
        import traceback; traceback.print_exc()
        AuditLog.log_action(admin_username=user.username, action='save_branding', target='branding',
                            status='failed', details={'error': str(e)}, source=get_client_ip())
        return _branding_page(user, error='The server could not write the "branding" folder next to app.py. Check that the account running the app can create and change files there.', status=500)
    except Exception as e:
        import traceback; traceback.print_exc()
        AuditLog.log_action(admin_username=user.username, action='save_branding', target='branding',
                            status='failed', details={'error': repr(e)[:300]}, source=get_client_ip())
        return _branding_page(user, error='The logo could not be saved. The details are in the server console.', status=500)
    AuditLog.log_action(admin_username=user.username, action='save_branding', target='branding',
                        status='success', details={'logo_changed': bool(raw), 'org_name': branding.org_name()},
                        source=get_client_ip())
    return redirect(url_for('settings_branding', notice='branding_saved'))


@app.route('/settings/branding/remove-logo', methods=['POST'])
@settings_access(permissions.can_manage_branding)
def settings_branding_remove_logo():
    import branding
    user = get_current_user()
    if not csrf_valid():
        abort(400)
    branding.remove_logo()
    AuditLog.log_action(admin_username=user.username, action='remove_logo', target='branding',
                        status='success', details={}, source=get_client_ip())
    return redirect(url_for('settings_branding', notice='logo_removed'))


@app.route('/settings/branding/logo', methods=['GET'])
@settings_access(permissions.can_manage_branding)
def settings_branding_logo():
    """The current logo, for the preview on the Branding page"""
    import branding
    if not branding.has_logo():
        abort(404)
    response = send_file(branding.LOGO_FILE, mimetype='image/png')
    response.headers['X-Content-Type-Options'] = 'nosniff'
    return response


@app.route('/settings/connection', methods=['GET'])
@login_required
def settings_connection():
    """The Demo / Live switch moved to the Integrations page; old links still land there."""
    return redirect(url_for('pages.integrations') + '#connection-mode')

@app.route('/integrations/connection/test', methods=['POST'])
@settings_access(permissions.can_manage_connection)
def settings_connection_test():
    """Read-only check of the saved Live settings. Works in either mode."""
    user = get_current_user()
    if not csrf_valid():
        abort(400)
    import config
    if config.missing_live_settings():
        return _connection_page(user, error='Some Live settings are not saved yet, so there is nothing to test.')
    _log(user.username, 'connection_test', 'success')
    return _connection_page(user, results=connection_test.run_all())

@app.route('/integrations/connection/mode', methods=['POST'])
@settings_access(permissions.can_manage_connection)
def settings_connection_mode():
    user = get_current_user()
    if not csrf_valid():
        abort(400)
    target = request.form.get('mode')
    if target not in (mode.DEMO, mode.LIVE):
        abort(400)
    error = _stepup_error(user)
    if error:
        return _connection_page(user, error=error)
    if target == mode.LIVE:
        import config
        if config.missing_live_settings():
            return _connection_page(user, error='Live mode needs the Google, Active Directory and email settings saved first (see below).')
        results = connection_test.run_all()
        if not all(ok for _, ok, _ in results):
            _log(user.username, 'mode_live', 'failed')
            return _connection_page(user, error='Live mode was not turned on because a check failed. Fix it and try again.', results=results)
    mode.set_mode(target, changed_by=user.username)
    integrations.invalidate_caches(provisional=False)
    _log(user.username, 'mode_' + target, 'success')
    return redirect(url_for('pages.integrations', notice='now_live' if target == mode.LIVE else 'now_demo'))

@app.route('/integrations/connection/reset-demo', methods=['POST'])
@settings_access(permissions.can_manage_connection)
def settings_connection_reset_demo():
    user = get_current_user()
    if not csrf_valid():
        abort(400)
    if not mode.is_demo():
        abort(400)
    from mock_connectors import reset_demo_data
    reset_demo_data()
    directory_cache.invalidate(provisional=False)
    _log(user.username, 'demo_reset', 'success')
    return redirect(url_for('pages.integrations', notice='demo_reset'))

@app.errorhandler(403)
def forbidden(error):
    """A page you are signed in for but not allowed to use"""
    return render_template('forbidden.html', user=get_current_user()), 403

# =====================================================================
# API: SYNC STATUS
# =====================================================================

@app.route('/api/sync-status', methods=['GET'])
@login_required
def api_sync_status():
    """
    Health of the default sync rule (Google Workspace to Active Directory),
    checked live with a read-only comparison on every call. The per-rule
    version is /api/v2/sync/health.
    """
    return jsonify(sync_service.legacy_status_response(integrations.default_rule()))

@app.route('/api/settings/email', methods=['GET'])
@login_required
def api_get_email_settings():
    """Get email settings status"""
    settings = AppSettings.get_or_create()
    return jsonify(settings.to_dict())

@app.route('/api/settings/email', methods=['POST'])
@login_required
@permission_required('trigger_sync')
def api_toggle_email_settings():
    """Toggle email sending on/off"""
    user = get_current_user()
    data = _json_object()
    send_emails = data.get('send_emails', False)
    if not isinstance(send_emails, bool):
        return jsonify({'error': 'send_emails must be true or false.'}), 400

    try:
        AppSettings.set_send_emails(send_emails)
        AuditLog.log_action(
            admin_username=user.username,
            action='toggle_email_settings',
            target='system',
            status='success',
            details={'send_emails': send_emails},
            source=get_client_ip()
        )
        return jsonify({'success': True, 'message': f'Email sending {"enabled" if send_emails else "disabled"}'})
    except Exception as e:
        return _server_error(e)

def _rule_from_request():
    """The sync rule a request names (?rule= or JSON rule_id), or the default rule"""
    raw = request.args.get('rule')
    if raw is None and request.is_json:
        raw = _json_object().get('rule_id')
    if raw in (None, ''):
        return integrations.default_rule(), None
    rule = integrations.get_rule(raw)
    if rule is None:
        return None, (jsonify({'error': 'Unknown sync rule.'}), 404)
    return rule, None


@app.route('/api/sync-preview', methods=['GET'])
@login_required
@permission_required('preview_sync')
def api_sync_preview():
    """What a sync of the rule would create, change and delete. Changes nothing."""
    rule, err = _rule_from_request()
    if err:
        return err
    if rule is None:
        return jsonify({'error': 'There is no sync rule. Add one on the Integrations page.'}), 400
    ok, reason = integrations.rule_runnable(rule)
    if not ok:
        return jsonify({'error': reason}), 400
    try:
        preview = integrations.sync_engine_for(rule).get_sync_preview()
        preview['rule'] = integrations.rule_public(rule)
        preview['counts'] = {k: v for k, v in sync_service.summarize(preview).items() if k != '_legacy'} \
            if not preview.get('error') else None
        user = get_current_user()
        AuditLog.log_action(admin_username=user.username, action='sync_preview', target=f'rule:{rule.id}',
                            status='failed' if preview.get('error') else 'success',
                            details={'counts': preview.get('counts'), 'error': preview.get('error')},
                            source=get_client_ip(), rule_id=rule.id, integration_id=rule.destination_id)
        return jsonify(preview)
    except Exception as e:
        return _server_error(e)

@app.route('/api/ignored-items', methods=['GET'])
@login_required
@permission_required('preview_sync')
def api_get_ignored_items():
    """Items a sync rule will never delete (all rules unless ?rule= is given)"""
    raw = request.args.get('rule')
    if raw:
        rule = integrations.get_rule(raw)
        if not rule:
            return jsonify({'error': 'Unknown sync rule.'}), 404
        return jsonify({'ignored_items': IgnoredSyncItem.get_all_ignored(rule.id)})
    return jsonify({'ignored_items': IgnoredSyncItem.get_all_ignored(all_rules=True)})

@app.route('/api/ignored-items', methods=['POST'])
@login_required
@permission_required('trigger_sync')
def api_add_ignored_item():
    """Keep an item in the destination: the rule will never delete it"""
    user = get_current_user()
    data = _json_object()
    rule, err = _rule_from_request()
    if err:
        return err
    if rule is None:
        return jsonify({'error': 'There is no sync rule.'}), 400

    item_type = data.get('type')  # 'user', 'group' or 'ou'
    item_identifier = data.get('identifier')  # email or name
    reason = data.get('reason')

    if not all([item_type, item_identifier]) or not isinstance(item_identifier, str):
        return jsonify({'error': 'Missing type or identifier'}), 400
    if item_type not in ('user', 'group', 'ou'):
        return jsonify({'error': 'Type must be user, group or ou'}), 400
    if len(item_identifier) > 400:
        return jsonify({'error': 'That identifier is too long.'}), 400

    try:
        reason = IgnoredSyncItem.clean_note(reason)
    except ValueError as e:
        return jsonify({'error': str(e)}), 400

    try:
        IgnoredSyncItem.add_ignored_item(item_type, item_identifier, reason, user.username, rule.id)
        AuditLog.log_action(admin_username=user.username, action='add_ignored_item', target=f'{item_type}:{item_identifier}',
                            status='success', details={'reason': reason}, source=get_client_ip(),
                            rule_id=rule.id, integration_id=rule.destination_id)
        return jsonify({'success': True, 'message': f'Added {item_identifier} to ignore list'})
    except Exception as e:
        return _server_error(e)

@app.route('/api/ignored-items/<item_type>/<path:item_identifier>', methods=['DELETE'])
@login_required
@permission_required('trigger_sync')
def api_remove_ignored_item(item_type, item_identifier):
    """Take an item off a rule's ignore list"""
    user = get_current_user()
    rule, err = _rule_from_request()
    if err:
        return err
    rule_id = rule.id if rule else None
    try:
        IgnoredSyncItem.remove_ignored_item(item_type, item_identifier, rule_id)
        AuditLog.log_action(admin_username=user.username, action='remove_ignored_item', target=f'{item_type}:{item_identifier}',
                            status='success', details={}, source=get_client_ip(), rule_id=rule_id)
        return jsonify({'success': True, 'message': f'Removed {item_identifier} from ignore list'})
    except Exception as e:
        return _server_error(e)

@app.route('/api/sync', methods=['POST'])
@login_required
@permission_required('trigger_sync')
def api_trigger_sync():
    """Apply a sync rule (the default rule unless rule_id is given). The page asks for confirmation first."""
    user = get_current_user()
    rule, err = _rule_from_request()
    if err:
        return err
    if rule is None:
        return jsonify({'success': False, 'error': 'There is no sync rule. Add one on the Integrations page.'}), 400
    ok, reason = integrations.rule_runnable(rule)
    if not ok:
        return jsonify({'success': False, 'error': reason}), 400

    try:
        success, differences, engine = sync_service.run(rule)
    except RuntimeError:
        return jsonify({'success': False, 'error': 'A sync of this rule is already running. Wait for it to finish.'}), 409
    except Exception as e:
        AuditLog.log_action(admin_username=user.username, action='trigger_sync', target=f'rule:{rule.id}', status='failed',
                            details={'error': str(e)}, source=get_client_ip(), rule_id=rule.id, integration_id=rule.destination_id)
        return jsonify({'success': False, 'error': str(e)}), 500

    failed = [d for d in (differences or []) if str(d.get('action', '')).endswith('_failed')]
    AuditLog.log_action(
        admin_username=user.username, action='trigger_sync', target=f'rule:{rule.id}',
        status=('failed' if not success else 'partial' if failed else 'success'),
        details={'differences': differences, 'logs': engine.sync_log[:10]},
        source=get_client_ip(), rule_id=rule.id, integration_id=rule.destination_id)

    status = SyncStatus.get_or_create()
    return jsonify({
        'success': success,
        'partial': bool(failed),
        'status': status.to_dict(),
        'logs': engine.sync_log[-20:],  # Last 20 log lines
        'differences': differences,  # per-item outcomes, including any *_failed entries
        # Temp passwords for users created while email is disabled.
        # Deliberately NOT included in the audit log (or anywhere else):
        # a one-time, in-memory handoff to the person who ran this sync.
        'pending_credentials': engine.pending_credentials
    })

# =====================================================================
# API: USERS
# =====================================================================

@app.route('/api/users', methods=['GET'])
@login_required
@permission_required('read')
def api_get_users():
    """Get all users from GWS"""
    try:
        users = get_directory_cache()['users']
        
        # Pagination
        page = _int_arg('page', 1, 1, 1_000_000)
        limit = _int_arg('limit', 20, 1, 100_000)
        per_page = min(limit, 20) if limit <= 20 else limit  # Allow large limits for "all"
        total = len(users)
        pages = (total + per_page - 1) // per_page if per_page <= 20 else 1
        
        start = (page - 1) * per_page
        end = start + per_page
        paginated_users = users[start:end]
        
        return jsonify({
            'users': paginated_users,
            'total': total,
            'page': page,
            'pages': pages,
            'per_page': per_page,
        })
    except Exception as e:
        return _server_error(e)

@app.route('/api/users/<email>', methods=['GET'])
@login_required
@permission_required('read')
def api_get_user(email):
    """Get full details of a specific user"""
    try:
        users = get_directory_cache()['users']
        
        user = next((u for u in users if u['email'] == email), None)
        if not user:
            return jsonify({'error': 'User not found'}), 404
        
        # Get AD status for this user
        ad = get_ad_connector()
        ad_users = ad.get_all_users()
        ad_user = next((u for u in ad_users if u['email'] == email), None)
        
        return jsonify({
            'gws': user,
            'ad': ad_user or {'status': 'not_in_ad'},
        })
    except Exception as e:
        return _server_error(e)


friendly_gws_error = ds.friendly_gws_error
create_in_both = ds.create_in_both


def _default_pair():
    """
    (Google connector, the AD its first enabled rule copies it to or None, that rule) for
    the older /api routes. The rule is looked up from that Google connection, not taken
    as the first rule of any connection.
    """
    gws = get_gws_connector()
    view = integrations.legacy_google_view()
    dest, rule = integrations.paired_destination(view) if view is not None else (None, None)
    ad = integrations.provider_for(dest).connector() if dest is not None else None
    return gws, ad, rule


def _finish(user, action, target, result, rule=None):
    status, body, audit_status, details = result
    if audit_status:
        AuditLog.log_action(admin_username=user.username, action=action, target=target, status=audit_status,
                            details=details, source=get_client_ip(),
                            integration_id=rule.source_id if rule else None, rule_id=rule.id if rule else None)
    return jsonify(body), status


def _refuse_admin_target(user, action, email, gws, kind='users', data=None):
    """
    A refusal (403 protected, 404 unknown group, 502 not checked) if a non-Owner tries to
    change or delete a directory administrator account, or a group that is (or syncs to)
    a protected AD group, else None. Fails closed.
    Same wording as the Directory page's API (directory_service.owner_only_refusal).
    """
    if user.role == permissions.OWNER:
        return None
    try:
        # Every AD this Google connection syncs to: looked up only when a non-Owner needs the check
        ads = [integrations.provider_for(d).connector()
               for d in integrations.sync_destinations(integrations.legacy_google_view())]
        refusal = ds.owner_only_refusal(kind, email, gws=gws, ads=ads, cache=directory_cache, data=data)
    except Exception as e:
        refusal = (f'Nothing was changed: the directory could not be reached to check whether {email} is protected '
                   f'({str(e).strip()[:160]}). Try again, or ask the Owner.'), 502
    if not refusal:
        return None
    text, status = refusal
    target = f'{"group" if kind == "groups" else "user"}:{email}'
    AuditLog.log_action(admin_username=user.username, action=action, target=target[:255], status='failed',
                        details={'refused': _REFUSED[status], 'error': text[:300]}, source=get_client_ip())
    return jsonify({'error': text}), status


_REFUSED = {403: 'protected account or group', 404: 'unknown group', 502: 'could not be checked'}


@app.route('/api/users', methods=['POST'])
@login_required
@permission_required('create_user')
def api_create_user():
    """Create a new user in Active Directory AND Google Workspace, or in neither"""
    user = get_current_user()
    data = _json_object()
    email = (data.get('email') or '').strip() if isinstance(data.get('email'), str) else ''
    try:
        gws, ad, rule = _default_pair()
    except Exception as e:
        AuditLog.log_action(admin_username=user.username, action='create_user', target=f'user:{email}', status='failed',
                            details={'error': str(e)}, source=get_client_ip())
        return jsonify({'error': f'Not created. Could not connect to a directory: {str(e)[:200]}'}), 400
    return _finish(user, 'create_user', f'user:{email}', ds.gws_create_user(gws, ad, directory_cache, data), rule)

@app.route('/api/users/<email>', methods=['PUT'])
@login_required
@permission_required('edit_user')
def api_update_user(email):
    """Update a user in Google (name, password, OU, groups); a new password also goes to AD"""
    user = get_current_user()
    data = _json_object()
    try:
        gws, ad, rule = _default_pair()
    except Exception as e:
        AuditLog.log_action(admin_username=user.username, action='edit_user', target=f'user:{email}', status='failed',
                            details={'error': str(e)}, source=get_client_ip())
        return jsonify({'error': str(e)[:300]}), 400
    refused = _refuse_admin_target(user, 'edit_user', email, gws)
    if refused:
        return refused
    return _finish(user, 'edit_user', f'user:{email}', ds.gws_update_user(gws, ad, directory_cache, email, data), rule)

@app.route('/api/users/<email>', methods=['DELETE'])
@login_required
@permission_required('delete_user')
def api_delete_user(email):
    """Delete a user from Google Workspace (AD follows at the next sync)"""
    user = get_current_user()
    try:
        gws = get_gws_connector()
    except Exception as e:
        return _finish(user, 'delete_user', f'user:{email}', (500, {'error': str(e)}, 'failed', {'error': str(e)}))
    refused = _refuse_admin_target(user, 'delete_user', email, gws)     # the sync removes the paired AD account too
    if refused:
        return refused
    return _finish(user, 'delete_user', f'user:{email}', ds.gws_delete_user(gws, directory_cache, email),
                   integrations.default_rule())

@app.route('/api/org-units', methods=['GET'])
@login_required
@permission_required('read')
def api_get_org_units():
    """
    Get all GWS organizational units for the OU picker (Add/Edit User
    modals). Includes a synthetic entry for the root OU since GWS's API
    never returns it as part of the sub-OU list.
    """
    try:
        gws = get_gws_connector()
        ous = gws.get_all_org_units()
        # Root isn't returned by orgunits().list() - add it manually so
        # it's selectable too. No extra API call needed (see the
        # disabled get_root_org_unit_name() in gws_connector.py for why
        # we're not fetching its real display name).
        all_ous = [{'path': '/', 'name': 'Root (top level)', 'parentPath': ''}] + ous
        return jsonify({'orgUnits': all_ous})
    except Exception as e:
        return _server_error(e)

# =====================================================================
# API: GROUPS
# =====================================================================

@app.route('/api/groups', methods=['GET'])
@login_required
@permission_required('read')
def api_get_groups():
    """Get all groups from GWS"""
    try:
        groups = get_directory_cache()['groups']
        
        # Pagination
        page = _int_arg('page', 1, 1, 1_000_000)
        limit = _int_arg('limit', 20, 1, 100_000)
        per_page = min(limit, 20) if limit <= 20 else limit  # Allow large limits for "all"
        total = len(groups)
        pages = (total + per_page - 1) // per_page if per_page <= 20 else 1
        
        start = (page - 1) * per_page
        end = start + per_page
        paginated_groups = groups[start:end]
        
        return jsonify({
            'groups': paginated_groups,
            'total': total,
            'page': page,
            'pages': pages,
            'per_page': per_page,
        })
    except Exception as e:
        return _server_error(e)

@app.route('/api/groups/<email>', methods=['GET'])
@login_required
@permission_required('read')
def api_get_group(email):
    """Get full details of a specific group"""
    try:
        cache = get_directory_cache()
        groups = cache['groups']
        
        group = next((g for g in groups if g['email'] == email), None)
        if not group:
            return jsonify({'error': 'Group not found'}), 404
        
        # Copy first so adding 'members' doesn't alter the cached group
        group = dict(group)
        group['members'] = list(cache['group_members_map'].get(email, []))
        
        # Get AD status for this group
        ad = get_ad_connector()
        ad_groups = ad.get_all_groups()
        sam_name = ad.sanitize_samaccountname(group['name'].replace(' ', ''))
        ad_group = next((g for g in ad_groups if g['samAccountName'] == sam_name), None)
        
        return jsonify({
            'gws': group,
            'ad': ad_group or {'status': 'not_in_ad'},
        })
    except Exception as e:
        return _server_error(e)

@app.route('/api/groups', methods=['POST'])
@login_required
@permission_required('create_group')
def api_create_group():
    """Create a new group in Active Directory AND Google Workspace, or in neither"""
    user = get_current_user()
    data = _json_object()
    email = (data.get('email') or '').strip() if isinstance(data.get('email'), str) else ''
    try:
        gws, ad, rule = _default_pair()
    except Exception as e:
        return _finish(user, 'create_group', f'group:{email}',
                       (400, {'error': f'Not created. Could not connect to a directory: {str(e)[:200]}'}, 'failed', {'error': str(e)}))
    return _finish(user, 'create_group', f'group:{email}', ds.gws_create_group(gws, ad, directory_cache, data), rule)

@app.route('/api/groups/<email>', methods=['PUT'])
@login_required
@permission_required('edit_group')
def api_update_group(email):
    """Update a Google group's name, description and members (AD follows at the next sync)"""
    user = get_current_user()
    data = _json_object()
    try:
        gws = get_gws_connector()
    except Exception as e:
        return _finish(user, 'edit_group', f'group:{email}', (500, {'error': str(e)}, 'failed', {'error': str(e)}))
    refused = _refuse_admin_target(user, 'edit_group', email, gws, kind='groups', data=data)   # the sync carries it to AD
    if refused:
        return refused
    return _finish(user, 'edit_group', f'group:{email}', ds.gws_update_group(gws, directory_cache, email, data),
                   integrations.default_rule())

@app.route('/api/groups/<email>', methods=['DELETE'])
@login_required
@permission_required('delete_group')
def api_delete_group(email):
    """Delete a group from Google Workspace (AD follows at the next sync)"""
    user = get_current_user()
    try:
        gws = get_gws_connector()
    except Exception as e:
        return _finish(user, 'delete_group', f'group:{email}', (500, {'error': str(e)}, 'failed', {'error': str(e)}))
    refused = _refuse_admin_target(user, 'delete_group', email, gws, kind='groups')
    if refused:
        return refused
    return _finish(user, 'delete_group', f'group:{email}', ds.gws_delete_group(gws, directory_cache, email),
                   integrations.default_rule())

# =====================================================================
# OVERVIEW, DIRECTORY, INTEGRATIONS AND ACTIVITY (blueprints/)
# =====================================================================
from blueprints import register_all          # noqa: E402  (after the app and helpers exist)
register_all(app)

# =====================================================================
# MAIN
# =====================================================================

if __name__ == '__main__':
    # Run Flask development server
    # For production, use a proper WSGI server (Gunicorn, Waitress, etc.)
    # HTTPS: set USE_HTTPS=true in .env once a certificate exists
    # (see README's HTTPS section for how to generate one). Falls back
    # to plain HTTP if the cert/key files aren't found, so this is
    # safe to leave on even before you've generated them.
    ssl_context = None
    if os.environ.get('USE_HTTPS', '').lower() == 'true':
        cert_path = paths.CERT_FILE
        key_path = paths.KEY_FILE
        if cert_path.exists() and key_path.exists():
            ssl_context = (str(cert_path), str(key_path))
            print(f"[OK] HTTPS enabled using {cert_path.name}")
        else:
            print(f"[WARNING] USE_HTTPS is true but {cert_path.name}/{key_path.name} not found in {cert_path.parent} - falling back to HTTP")
    
    # Listens on this computer only until you say otherwise. To let other
    # computers on your network reach it, put ANYDIRECTORY_HOST=0.0.0.0 in .env
    # (and use HTTPS: see docs/deployment.md). ANYDIRECTORY_PORT changes the port.
    # The old GWS2AD_HOST / GWS2AD_PORT names still work.
    host = paths.env('HOST', '127.0.0.1')
    port = int(paths.env('PORT', 443 if ssl_context else 5000))
    print(f"[OK] Open {'https' if ssl_context else 'http'}://{'localhost' if host == '127.0.0.1' else host}:{port}")
    if not ssl_context and host not in ('127.0.0.1', 'localhost', '::1'):
        print("[WARNING] Other computers can reach this over plain HTTP, so passwords and codes cross the network unencrypted.")
        print("          Turn on HTTPS (USE_HTTPS=true with cert.pem and key.pem, see docs/deployment.md).")

    # The self-service password reset page: a second small service, same address,
    # its own port (RESET_PORTAL_PORT, default 8443). HTTPS only: it uses cert.pem and
    # key.pem and does not start without them.
    # RESET_PORTAL=false in .env turns it off. See docs/password-reset-portal.md.
    import reset_portal
    reset_portal.start_in_background(host, ssl_context, main_port=port)

    app.run(
        host=host,
        port=port,
        debug=False,      # Set to True for development only
        threaded=True,
        ssl_context=ssl_context,
    )
