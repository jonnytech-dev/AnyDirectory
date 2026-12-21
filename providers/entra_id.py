"""
providers/entra_id.py
=====================
Microsoft Entra ID (formerly Azure AD), through Microsoft Graph v1.0.

STATUS: read-only. This version signs in, reads users, groups and
administrative units, and tests the connection. It does not create, change or
delete anything in Entra, and it cannot be a sync source or destination yet.
It has been tested against recorded Graph responses (tests/test_providers.py),
not against a live tenant: run Test connection on your own tenant first.

Authentication: an app registration with a client secret (OAuth 2.0 client
credentials). No user password is ever used. Grant these Microsoft Graph
APPLICATION permissions and give admin consent:
    User.Read.All          read users
    Group.Read.All         read groups and their member counts
    AdministrativeUnit.Read.All   optional, to list administrative units

Administrative units are NOT organizational units: they scope admin roles and
do not hold objects the way an AD or Google OU does. The Directory page shows
them separately and never treats them as interchangeable with OUs.

Transport: HTTPS to login.microsoftonline.com and graph.microsoft.com with the
system's certificate checks (Python's default SSL context). The token is kept in
memory only, for less than its lifetime, and never logged.
"""
import json
import re
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

from .base import (Cap, ConnectionResult, DirectoryGroup, DirectoryOU, DirectoryProvider,
                   DirectoryUser, ProviderError)

LOGIN_HOST = 'https://login.microsoftonline.com'
GRAPH = 'https://graph.microsoft.com/v1.0'
TIMEOUT = 20
MAX_PAGES = 50                      # 50 x 999 objects: a safety stop, never an endless loop
_GUID = re.compile(r'^[0-9a-fA-F-]{36}$')
_DOMAIN = re.compile(r'^[A-Za-z0-9.-]{3,253}$')

_tokens = {}                        # integration id -> (token, expires_at); memory only
_tokens_lock = threading.Lock()

# The function that performs an HTTP request. Tests replace it with recorded answers.
def _http(method, url, data=None, headers=None):
    req = urllib.request.Request(url, data=data, method=method, headers=headers or {})
    ctx = ssl.create_default_context()
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT, context=ctx) as resp:
            return resp.status, json.loads(resp.read().decode('utf-8') or '{}')
    except urllib.error.HTTPError as e:
        try:
            body = json.loads(e.read().decode('utf-8') or '{}')
        except ValueError:
            body = {}
        return e.code, body


def validate_config(config, secrets):
    """Problems with the settings, as plain sentences (empty list = fine)."""
    problems = []
    tenant = (config.get('tenant_id') or '').strip()
    if not (_GUID.match(tenant) or _DOMAIN.match(tenant)):
        problems.append('Tenant ID must be the directory (tenant) ID or its primary domain.')
    if not _GUID.match((config.get('client_id') or '').strip()):
        problems.append('Client ID must be the application (client) ID, a GUID.')
    if not (secrets.get('client_secret') or '').strip():
        problems.append('A client secret is required.')
    return problems


def _graph_error(status, body):
    err = (body or {}).get('error')
    code = err.get('code') if isinstance(err, dict) else err
    desc = (err.get('message') if isinstance(err, dict) else (body or {}).get('error_description')) or ''
    hint = {
        'invalid_client': 'The client secret is wrong or expired.',
        'unauthorized_client': 'The application is not allowed to use client credentials in this tenant.',
        'invalid_request': 'The tenant ID or client ID is not right.',
        'Authorization_RequestDenied': 'The app registration is missing a Microsoft Graph permission or admin consent.',
        'Forbidden': 'The app registration is missing a Microsoft Graph permission or admin consent.',
    }.get(code or '', 'Microsoft Graph refused the request.')
    # Keep only the first line of Microsoft's text; it never contains the secret.
    return f"{hint} [{status} {code or ''}: {desc.splitlines()[0][:160] if desc else ''}]".strip()


class EntraIdProvider(DirectoryProvider):
    type_key = 'entra_id'
    display_name = 'Microsoft Entra ID'

    def capabilities(self):
        # Read-only in this version, live or demo
        return {Cap.TEST_CONNECTION, Cap.LIST_USERS, Cap.LIST_GROUPS, Cap.LIST_ADMIN_UNITS}

    # ---- auth
    def _token(self):
        c, s = self.integration.config, self.integration.secrets
        problems = validate_config(c, s)
        if problems:
            raise ProviderError(' '.join(problems))
        with _tokens_lock:
            cached = _tokens.get(self.integration.id)
            if cached and cached[1] > time.time() + 60:
                return cached[0]
        url = f"{LOGIN_HOST}/{urllib.parse.quote(c['tenant_id'].strip())}/oauth2/v2.0/token"
        form = urllib.parse.urlencode({
            'client_id': c['client_id'].strip(), 'client_secret': s['client_secret'],
            'scope': 'https://graph.microsoft.com/.default', 'grant_type': 'client_credentials',
        }).encode()
        try:
            status, body = _http('POST', url, form, {'Content-Type': 'application/x-www-form-urlencoded'})
        except (urllib.error.URLError, OSError) as e:
            raise ProviderError(f'Could not reach Microsoft sign-in ({str(e)[:120]}).')
        if status != 200 or not body.get('access_token'):
            raise ProviderError(_graph_error(status, body))
        token = body['access_token']
        with _tokens_lock:
            _tokens[self.integration.id] = (token, time.time() + int(body.get('expires_in', 3600)))
        return token

    def forget_token(self):
        with _tokens_lock:
            _tokens.pop(self.integration.id, None)

    def _get_all(self, path):
        """Every page of a Graph list (follows @odata.nextLink, only on graph.microsoft.com)."""
        token = self._token()
        url, items = GRAPH + path, []
        for _ in range(MAX_PAGES):
            try:
                status, body = _http('GET', url, None, {'Authorization': f'Bearer {token}', 'Accept': 'application/json',
                                                       'ConsistencyLevel': 'eventual'})
            except (urllib.error.URLError, OSError) as e:
                raise ProviderError(f'Could not reach Microsoft Graph ({str(e)[:120]}).')
            if status != 200:
                if status == 401:
                    self.forget_token()
                raise ProviderError(_graph_error(status, body))
            items.extend(body.get('value', []))
            nxt = body.get('@odata.nextLink')
            if not nxt:
                return items
            if not nxt.startswith(GRAPH + '/'):
                raise ProviderError('Microsoft Graph returned an unexpected next-page address; stopped.')
            url = nxt
        raise ProviderError('Stopped after too many pages from Microsoft Graph.')

    # ---- read
    def test_connection(self):
        if self.demo:
            return ConnectionResult(True, 'Demo data: no connection is made in Demo mode.', [('Demo', True, 'Sample data')])
        try:
            self.forget_token()
            token = self._token()
            status, body = _http('GET', GRAPH + '/users?$top=1&$select=id', None, {'Authorization': f'Bearer {token}'})
            if status != 200:
                raise ProviderError(_graph_error(status, body))
            return ConnectionResult(True, 'Signed in to Microsoft Graph and read users.',
                                    [('Sign-in (client credentials)', True, 'Token received'), ('Read users', True, 'User.Read.All works')])
        except ProviderError as e:
            return ConnectionResult(False, str(e)[:300], [('Microsoft Graph', False, str(e)[:300])])

    def list_users(self):
        if self.demo:
            from .demo_fixtures import entra_users
            return entra_users()
        rows = self._get_all('/users?$select=id,displayName,givenName,surname,mail,userPrincipalName,accountEnabled&$top=999')
        return [DirectoryUser(
            id=r['id'], display_name=r.get('displayName') or r.get('userPrincipalName', ''),
            email=r.get('mail') or r.get('userPrincipalName', ''), first_name=r.get('givenName') or '',
            last_name=r.get('surname') or '', ou='',
            status='active' if r.get('accountEnabled', True) else 'disabled',
            ref={'objectId': r['id'], 'userPrincipalName': r.get('userPrincipalName', '')}) for r in rows]

    def list_groups(self):
        if self.demo:
            from .demo_fixtures import entra_groups
            return entra_groups()
        rows = self._get_all('/groups?$select=id,displayName,mail,description&$top=999')
        return [DirectoryGroup(id=r['id'], name=r.get('displayName') or r['id'], email=r.get('mail') or '',
                               description=r.get('description') or '', member_count=None,
                               ref={'objectId': r['id']}) for r in rows]

    def list_ous(self):
        """Administrative units, labeled as such (kind='administrative_unit')."""
        if self.demo:
            from .demo_fixtures import entra_admin_units
            return entra_admin_units()
        rows = self._get_all('/directory/administrativeUnits?$select=id,displayName,description')
        return [DirectoryOU(id=r['id'], name=r.get('displayName') or r['id'], path='', parent='',
                            kind='administrative_unit', ref={'objectId': r['id']}) for r in rows]
