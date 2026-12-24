"""
connection_test.py
==================
Checks the saved Google Workspace, Active Directory and email settings
before the Owner switches the app from Demo to Live. Read-only: it signs in
and reads one thing from each, and changes nothing. For Active Directory it
also reads what the service account is allowed to do (ad_permissions.py).

Each check returns (name, ok, message) with a plain-English message.
"""
import ssl
import smtplib

from config import SMTP_CONFIG


def check_google():
    try:
        from gws_connector import GWSConnector
        users = GWSConnector().get_all_users()
        return ('Google Workspace', True, f'Signed in and read {len(users)} user(s).')
    except Exception as e:
        return ('Google Workspace', False, _hint_google(str(e)))


def check_ad():
    return check_ad_all()[0]


def check_ad_all():
    """Sign-in, then what the service account may do (ad_permissions.py, read-only). One line per item."""
    try:
        from ad_connector import ADConnector
        ad = ADConnector()
        count = len(ad.get_all_users())
    except Exception as e:
        return [('Active Directory', False, str(e))]
    lines = [('Active Directory', True, f'Signed in over LDAPS and read {count} user(s) under the base DN.')]
    cfg = ad.cfg or {}
    if cfg.get('tls_validate') or cfg.get('tls_ca_file'):
        lines.append(('AD certificate', True, "The domain controller's certificate was checked and is trusted."))
    else:
        # Not a failure (older installs keep working), but said plainly every time
        lines.append(('AD certificate', True, "Not checked. A fake server on your network could collect the service "
                      "account password. Turn it on with  setup_secrets.py --live  (Check the domain controller's certificate: yes)."))
    try:
        import ad_permissions
        for label, status, detail in ad_permissions.check(ad):
            # A missing right fails the check (Live would fail at the first create); "could not check" does not
            lines.append((f'AD permission: {label}', status != 'missing', ('Not checked: ' if status == 'unknown' else '') + detail))
    except Exception as e:
        lines.append(('AD permissions', True, f'Not checked: {str(e)[:200]}'))
    return lines


def check_email():
    try:
        with smtplib.SMTP(SMTP_CONFIG['smtp_server'], SMTP_CONFIG['smtp_port'], timeout=15) as server:
            server.starttls(context=ssl.create_default_context())   # checks the mail server's certificate
            server.login(SMTP_CONFIG['from_address'], SMTP_CONFIG['password'])
        return ('Email', True, 'The mail server accepted the sign-in.')
    except Exception as e:
        return ('Email', False, str(e))


def _hint_google(text):
    low = text.lower()
    if 'unauthorized_client' in low:
        return ('Google refused the delegation. In the Admin console (Security > API controls > Domain-wide delegation) '
                'the service account\'s client ID must be listed with the three Directory scopes. ' + text)
    if 'invalid_grant' in low:
        return ('Google would not let the service account act as the admin address. Check that the "admin to act as" '
                'address is a real super admin in your domain. ' + text)
    if 'no such file' in low or 'errno 2' in low:
        return 'The service account key file was not found at the saved path. ' + text
    return text


def run_all():
    """All three checks. Email is included so a bad password is caught before the first real sync."""
    return [check_google(), *check_ad_all(), check_email()]
