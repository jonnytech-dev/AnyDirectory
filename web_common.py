"""
web_common.py
=============
Small helpers shared by app.py and the route modules in blueprints/.

They live here, not in app.py, because app.py is usually started as a script
(`python app.py`), and a module that imported it would load a second copy.
"""
from functools import wraps

from flask import jsonify, make_response, render_template, request

import serial
import twofa
from auth import get_client_ip, get_current_user
from database import db, AuditLog


def log(username, action, status, details=None, target='system', integration_id=None, rule_id=None):
    """One line in the audit log"""
    AuditLog.log_action(admin_username=username, action=action, target=target, status=status,
                        details=details, source=get_client_ip(), integration_id=integration_id, rule_id=rule_id)


def minutes(seconds):
    """Seconds rounded UP to whole minutes, for messages like 'try again in 5 minutes'"""
    return max(1, -(-int(seconds) // 60))


def no_store(response):
    """Pages that show secrets or recovery codes must never be kept in the browser's cache"""
    response.headers['Cache-Control'] = 'no-store, max-age=0'
    response.headers['Pragma'] = 'no-cache'
    return response


def render_no_store(template, **context):
    return no_store(make_response(render_template(template, **context)))


def stepup_error(user, code=None):
    """
    Sensitive actions ask for the person's own current 6-digit code, so a
    stolen sign-in cannot quietly make changes. Returns an error message, or None.
    """
    if code is None:
        code = request.form.get('code', '')
    # One code check at a time per account: parallel guesses are all counted, a code is used once
    with serial.one_at_a_time('2fa', user.id):
        db.session.refresh(user)
        locked_for = twofa.lock_seconds_left(user)
        if locked_for:
            return f'Too many incorrect codes. Try again in {minutes(locked_for)} minute(s).'
        ok = twofa.check_code(user, code)
        db.session.commit()
    if not ok:
        log(user.username, '2fa_stepup', 'failed')
        return 'Your 6-digit code is not correct.'
    return None


def api_permission(check, message='You do not have permission to do this.'):
    """
    JSON route guard: signed in AND check(user) true, otherwise 401/403 JSON.
    check is a permissions.py rule or a permission key string.
    """
    def decorator(f):
        @wraps(f)
        def wrapped(*args, **kwargs):
            user = get_current_user()
            if not user:
                return jsonify({'error': 'Your session ended. Sign in again.'}), 401
            ok = user.has_permission(check) if isinstance(check, str) else check(user)
            if not ok:
                return jsonify({'error': message}), 403
            return f(*args, **kwargs)
        return wrapped
    return decorator


def json_body():
    data = request.get_json(silent=True)
    return data if isinstance(data, dict) else {}
