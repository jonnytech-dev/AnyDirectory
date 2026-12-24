"""
auth.py
=======
Login, session management, and permission checking.
"""

import hmac
from werkzeug.security import check_password_hash, generate_password_hash
import secrets
import time

# The longest a sign-in lasts, however active it is. 15 minutes without a
# request also ends it (PERMANENT_SESSION_LIFETIME in config.py).
MAX_SESSION_SECONDS = 12 * 3600
from datetime import datetime
from flask import session, redirect, url_for, request
from functools import wraps
from database import Admin, db

# How long someone has to finish the second sign-in step after the password
PENDING_LOGIN_SECONDS = 300


def login_user(username, password):
    """
    Authenticate user and return admin object if successful.
    Returns None if authentication fails.
    """
    admin = Admin.query.filter_by(username=username).first()

    # Only checks the password. The login time is recorded by complete_login()
    # once the whole sign-in (including two-step verification) is finished.
    # A missing account is checked against a stand-in hash, so the answer takes
    # the same time and does not reveal which usernames exist.
    if not admin:
        check_password_hash(_dummy_hash(), password)
        return None
    if admin.check_password(password) and admin.is_active:
        return admin

    return None


_DUMMY = []


def _dummy_hash():
    if not _DUMMY:
        _DUMMY.append(generate_password_hash(secrets.token_urlsafe(16), method='pbkdf2:sha256'))
    return _DUMMY[0]


def _account_stamp(admin):
    """Ties a session to this very account, so a new account that is given a deleted one's id is never signed in by it"""
    return admin.created_at.isoformat() if admin.created_at else ''


def set_session(admin):
    """Store admin info in Flask session"""
    started = session.get('login_at') if session.get('user_id') == admin.id else None
    session['user_id'] = admin.id
    session['username'] = admin.username
    session['role'] = admin.role
    session['epoch'] = admin.session_epoch or 0
    session['account'] = _account_stamp(admin)
    session['login_at'] = started or time.time()
    session.permanent = True


def complete_login(admin):
    """The whole sign-in is done: record it and start the real session"""
    admin.last_login = datetime.utcnow()
    db.session.commit()
    session.clear()
    set_session(admin)


def start_pending_login(admin, mode):
    """
    The password was right but the second step is still to do. This is
    stored under different session keys than a real login, so none of the
    login_required pages let the person in yet.
    mode is 'verify' (enter a code) or 'enroll' (set up the authenticator app).
    """
    session.clear()
    session['pending_uid'] = admin.id
    session['pending_mode'] = mode
    session['pending_at'] = time.time()
    session.permanent = True


def get_pending_admin(mode):
    """The admin waiting on the second step, or None (nobody, wrong step, or too slow)"""
    uid = session.get('pending_uid')
    if not uid or session.get('pending_mode') != mode:
        return None
    if time.time() - session.get('pending_at', 0) > PENDING_LOGIN_SECONDS:
        return None
    return Admin.query.filter_by(id=uid, is_active=True).first()


def clear_pending_login():
    for key in ('pending_uid', 'pending_mode', 'pending_at'):
        session.pop(key, None)


def csrf_token():
    """A per-session token that forms must send back, so other sites can't submit them"""
    token = session.get('_csrf')
    if not token:
        token = secrets.token_urlsafe(32)
        session['_csrf'] = token
    return token


def csrf_valid():
    sent = request.form.get('csrf_token', '')
    return bool(sent) and hmac.compare_digest(session.get('_csrf', ''), sent)


def get_current_user():
    """Get current logged-in admin"""
    if 'user_id' not in session:
        return None
    
    admin = Admin.query.filter_by(id=session.get('user_id')).first()
    # An account only counts as signed in once two-step verification is set
    # up. This also ends the session of anyone whose two-step was just reset
    # or who was already signed in before two-step existed.
    if not admin or not admin.is_active or not admin.two_factor_enabled or not _session_still_valid(admin):
        if 'user_id' in session:
            session.clear()          # a dead session is not kept alive by later requests
        return None
    return admin


def _session_still_valid(admin):
    """
    False once the account signed out everywhere (new password, two-step reset or new
    device, deactivation), once the session is older than MAX_SESSION_SECONDS, or if
    the session belongs to a deleted account whose id was given to a new one.
    """
    try:
        epoch_ok = int(session.get('epoch', -1)) == int(admin.session_epoch or 0)
        age = time.time() - float(session.get('login_at', 0))
    except (TypeError, ValueError):
        return False
    stamp_ok = hmac.compare_digest(str(session.get('account', '')), _account_stamp(admin))
    return epoch_ok and stamp_ok and 0 <= age <= MAX_SESSION_SECONDS


def logout_user():
    """Clear session"""
    session.clear()


def login_required(f):
    """Decorator: require login"""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not get_current_user():
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function


def permission_required(action):
    """
    Decorator: require specific permission
    Usage: @permission_required('create_user')
    """
    def decorator(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            user = get_current_user()
            if not user:
                return redirect(url_for('login'))
            
            if not user.has_permission(action):
                return {'error': f'Permission denied. You need {action} permission.'}, 403
            
            return f(*args, **kwargs)
        return decorated_function
    return decorator


def get_client_ip():
    """
    The address shown in the audit log. Anyone can send an X-Forwarded-For
    header, so it is only believed when ANYDIRECTORY_TRUST_PROXY=true says a
    reverse proxy of your own sits in front, and then only its last entry
    (the one that proxy added).
    """
    import os
    if os.environ.get('ANYDIRECTORY_TRUST_PROXY', '').strip().lower() in ('1', 'true', 'yes', 'on'):
        forwarded = request.headers.get('X-Forwarded-For', '')
        if forwarded.strip():
            return forwarded.split(',')[-1].strip()[:64]
    return (request.remote_addr or '')[:64]


def logout_token_valid():
    """The sign-out link carries the form token, so another site cannot sign people out"""
    sent = request.args.get('t', '') or request.form.get('csrf_token', '')
    return bool(sent) and hmac.compare_digest(str(session.get('_csrf', '')), sent)
