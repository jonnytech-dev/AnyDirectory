"""
directory_service.py
====================
Reading and changing directory objects, for the Directory page and the older
/api/users and /api/groups routes.

Google Workspace writes keep GWS2AD's behavior exactly:
  - Add User / Add Group are all-or-nothing across Google and the Active
    Directory that a sync rule copies Google to: AD first (stricter rules), then
    Google; if Google fails, the AD copy is removed again.
  - A password set in Edit User goes to Google and to that AD together.
  - Everything else changes Google; AD follows at the next sync.
With no sync rule from that Google integration, only Google is changed.

Active Directory writes are direct. When a sync rule writes to that AD, a new
item is also put on the rule's ignore list so the sync does not delete it
(see blueprints/api.py _destination_followup and integrations.keep_direct_create).

Every function returns (http_status, body, audit_status, audit_details). The
caller writes the audit entry, because it knows who is acting.
"""
import re

from ad_connector import friendly_ad_error
from providers import Cap, ProviderError, UnsupportedOperation

EMAIL_MAX = 254



def _by_lower(items):
    """{lowercased: first spelling given}: email addresses compare without case, the original is what gets sent"""
    out = {}
    for item in items or []:
        out.setdefault(str(item).strip().lower(), str(item).strip())
    out.pop('', None)
    return out

def friendly_gws_error(error_str, what='', name=''):
    """Plain reason for a failed Google Workspace call. Keeps the raw text at the end so nothing is hidden."""
    low = error_str.lower()
    if 'invalid password' in low:
        why = 'Google Workspace rejected the password (it needs at least 8 characters)'
    elif 'duplicate' in low or 'already exists' in low or 'entity already exists' in low:
        why = f'{what or "It"} {name} already exists in Google Workspace'.replace('  ', ' ')
    elif 'invalid email' in low or 'invalid primaryemail' in low or 'invalid group email' in low:
        why = f'Google Workspace says the address {name} is not valid (check the domain)'
    elif 'unauthorized' in low or 'forbidden' in low or 'not authorized' in low or 'insufficient permission' in low:
        why = 'The Google service account is not authorized for this. Check its domain-wide delegation and scopes'
    elif 'unauthenticated' in low or 'invalid_grant' in low:
        why = 'Google Workspace sign-in failed. Check the service account key and delegated admin'
    elif 'deadline' in low or 'timed out' in low or 'timeout' in low or 'connection' in low:
        why = 'Google Workspace could not be reached or timed out'
    else:
        why = 'Google Workspace refused the request'
    return f"{why}. [{error_str[:300]}]"


def create_in_both(kind, label, create_ad, create_gws, delete_ad):
    """
    All-or-nothing create across Active Directory and Google Workspace.
    Active Directory goes first because its rules (password policy, names, OUs) are the stricter
    ones and its connector cleans up after itself. Google goes second. If Google fails, what was
    made in AD is deleted again. Returns (ok, message, details).
    """
    ok, ad_error = create_ad()
    if not ok:
        return False, f"Not created. {kind} failed in Active Directory: {ad_error} Nothing was created in Google Workspace.", {'failed_in': 'Active Directory', 'error': ad_error}
    try:
        create_gws()
    except Exception as e:
        gws_error = friendly_gws_error(str(e), kind, label)
        removed, remove_error = delete_ad()
        if removed:
            tail = 'The copy made in Active Directory was removed again, so nothing was created anywhere.'
        else:
            tail = f'The copy already made in Active Directory could NOT be removed ({remove_error}). Delete it by hand so the two stay consistent.'
        return False, f"Not created. {kind} failed in Google Workspace: {gws_error} {tail}", {'failed_in': 'Google Workspace', 'error': gws_error, 'ad_rolled_back': bool(removed)}
    return True, '', {}


def _s(data, key, default=''):
    v = data.get(key, default)
    return v.strip() if isinstance(v, str) else default


def _str_list(value):
    return [v for v in value if isinstance(v, str)] if isinstance(value, list) else []


# ---------------------------------------------------------------------------
# Google Workspace (with its paired Active Directory, if a rule exists)
# ---------------------------------------------------------------------------
class CheckFailed(Exception):
    """A directory could not say whether a user or group is protected, so the change is refused"""


class UnknownGroup(CheckFailed):
    """The group is not known by that address, so it cannot be checked (answered with 404, not 403)"""


def _short(e):
    return str(e).strip()[:160] or type(e).__name__


def _ad_reason(ad, kind, name):
    """Why the AD connector protects a user or group, or None (any AD connector, old or new)"""
    why = getattr(ad, 'protected_user_reason' if kind == 'users' else 'protected_group_reason', None)
    if why is not None:
        return why(name)
    check = getattr(ad, 'is_protected_user' if kind == 'users' else 'is_protected_group', None)
    if check is not None and check(name):
        return 'is an Active Directory administrator account' if kind == 'users' else 'is a protected Active Directory group'
    return None


def _sam_for(ad, name):
    """The sAMAccountName the sync gives a Google group of this name in this AD"""
    sanitize = getattr(ad, 'sanitize_samaccountname', None)
    if sanitize is None:
        from ad_connector import ADConnector
        sanitize = ADConnector.sanitize_samaccountname
    return sanitize(name.strip().replace(' ', ''))


def protected_target(kind, ident, gws=None, ads=(), group_name=None, new_group_name=None):
    """
    Why this user or group is off limits to everyone but the Owner, as a sentence
    without its full stop, or None. Off limits are: Google Workspace super admins and
    delegated admins, and Active Directory accounts and groups AD itself protects
    (the built-in admin groups, adminCount=1, critical system objects). Changing one
    of those would give more power than the app's roles grant: a new password for a
    super admin is the whole tenant. The password reset page refuses them too.
    ads: every AD the change reaches (each sync destination of a Google connection,
    or the AD being changed). Protected in any one of them is protected.
    A Google user may be named by an alias or its ID: AD is also asked about the main
    address, because that is the account the change and the next sync reach.
    A Google group is checked as the AD group the sync writes: the one its current
    name maps to (group_name) and, for a rename, the one its new name maps to.
    Raises CheckFailed if a directory cannot be asked, so the caller refuses.
    """
    ident = ident.strip() if isinstance(ident, str) else ''
    if not ident:
        return None
    ads = [a for a in (ads or ()) if a is not None]
    if kind == 'users':
        subject, names = ident, [ident]
        if gws is not None:
            try:
                info = gws.get_user_security_info(ident)
            except Exception as e:
                raise CheckFailed(f'Google Workspace could not be asked whether {ident} is an administrator ({_short(e)})')
            primary = (info or {}).get('email')
            if isinstance(primary, str) and primary.strip() and primary.strip().lower() != ident.lower():
                subject = f'{ident} (the account {primary.strip()})'
                names.append(primary.strip())
            if info and info.get('isAdmin'):
                return f'{subject} is a Google Workspace super admin'
            if info and info.get('isDelegatedAdmin'):
                return f'{subject} has a Google Workspace admin role'
        for ad in ads:
            for name in names:
                try:
                    why = _ad_reason(ad, 'users', name)
                except Exception as e:
                    raise CheckFailed(f'Active Directory could not be asked whether {name} is an administrator account ({_short(e)})')
                if why:
                    return f'{subject} {why}'
        return None
    if kind == 'groups':
        if gws is None:                                   # an AD group, named by its sAMAccountName
            for ad in ads:
                try:
                    why = _ad_reason(ad, 'groups', ident)
                except Exception as e:
                    raise CheckFailed(f'Active Directory could not be asked whether {ident} is a protected group ({_short(e)})')
                if why:
                    return f'{ident} {why}'
            return None
        for name, renaming in ((group_name, False), (new_group_name, True)):
            if not isinstance(name, str) or not name.strip():
                continue
            for ad in ads:
                sam = _sam_for(ad, name)
                if not sam:
                    continue
                try:
                    why = _ad_reason(ad, 'groups', sam)
                except Exception as e:
                    raise CheckFailed(f'Active Directory could not be asked whether {sam}, the group {ident} syncs to, '
                                      f'is protected ({_short(e)})')
                if why and renaming:
                    return f'renaming {ident} to "{name.strip()}" would make it sync to the Active Directory group {sam}, which {why}'
                if why:
                    return f'{ident} syncs to the Active Directory group {sam}, which {why}'
    return None


def owner_only_refusal(kind, ident, gws=None, ads=(), cache=None, data=None):
    """
    (error, status) for a non-Owner who tries to change or delete a protected user or
    group, or None. Every route uses this, so the wording is the same everywhere:
      403  it is protected: what, why, and that only the Owner can change it
      404  a Google group not known by that address (it cannot be checked)
      502  a directory did not answer the check, so nothing was changed
    ads: every AD the change reaches. cache and data are for a Google group: its
    current name and a requested new name.
    """
    try:
        names = (None, None)
        if kind == 'groups' and gws is not None and ads:
            names = google_group_names(cache, ident, data)
        why = protected_target(kind, ident, gws=gws, ads=ads, group_name=names[0], new_group_name=names[1])
    except UnknownGroup as e:
        return f'Nothing was changed: {e}.', 404
    except CheckFailed as e:
        return f'Nothing was changed: {e}. Try again, or ask the Owner.', 502
    if not why:
        return None
    things = 'administrator accounts' if kind == 'users' else 'protected groups and the groups that sync to them'
    return f'Nothing was changed: {why}. Only the Owner can change or delete {things}.', 403


def google_group_names(cache, email, data=None):
    """
    A Google group's current name (from the read cache) and the new name a change asks
    for, or None. The current name must be found: a group named by an alias or ID is
    not in the cache, and is refused rather than checked by its new name alone.
    """
    low = email.strip().lower() if isinstance(email, str) else ''
    try:
        groups = cache.snapshot().get('groups', [])
    except Exception as e:
        raise CheckFailed(f'Google Workspace could not be asked about the group {email} ({_short(e)})')
    names = [g.get('name') for g in groups if low and (g.get('email') or '').strip().lower() == low and g.get('name')]
    if not names:
        raise UnknownGroup(f"{email} is not the main address of a group here (use the group's main email address, "
                           'or refresh the page if the group is new)')
    wanted = (data or {}).get('name')
    return names[0], (wanted.strip() if isinstance(wanted, str) and wanted.strip() else None)


def gws_create_user(gws, ad, cache, data):
    email = _s(data, 'email')
    first_name = _s(data, 'firstName')
    last_name = _s(data, 'lastName')
    password = _s(data, 'password')
    confirm = data.get('confirmPassword')
    org_unit_path = _s(data, 'orgUnitPath', '/') or '/'
    groups = _str_list(data.get('groups', []))
    target = f'user:{email}'

    if not all([email, first_name, last_name, password]):
        return 400, {'error': 'Missing required fields (email, first name, last name, password)'}, None, None
    if len(email) > EMAIL_MAX:
        return 400, {'error': 'That email address is too long.'}, None, None
    if not isinstance(confirm, str) or confirm.strip() != password:
        return 400, {'error': 'The two passwords do not match. Nothing was created.'}, None, None

    def fail(message, details):
        return 400, {'error': message}, 'failed', details

    # Look first, so we never touch an account that already exists on either side
    try:
        if gws.get_user_security_info(email):
            return fail(f'Not created. {email} already exists in Google Workspace. Nothing was created.', {'error': 'exists in Google Workspace'})
    except Exception as e:
        return fail(f'Not created. Google Workspace could not be checked: {friendly_gws_error(str(e))} Nothing was created.', {'error': str(e)})
    if ad is not None:
        try:
            if ad.has_user(email):
                return fail(f'Not created. {email} already exists in Active Directory. Nothing was created.', {'error': 'exists in Active Directory'})
        except Exception as e:
            return fail(f'Not created. Active Directory could not be checked: {friendly_ad_error(e)} Nothing was created.', {'error': str(e)})

        def create_ad():
            ok, _temp, error = ad.create_user(email, first_name, last_name, f'{first_name} {last_name}'.strip(),
                                              org_unit_path, '', password=password)
            return ok, error

        ok, message, details = create_in_both(
            'User', email, create_ad,
            lambda: gws.create_user(email, first_name, last_name, password, org_unit_path),
            lambda: ad.delete_user(email))
        if not ok:
            return fail(message, details)
        created_in = 'Active Directory and Google Workspace'
    else:
        try:
            gws.create_user(email, first_name, last_name, password, org_unit_path)
        except Exception as e:
            return fail(f'Not created. {friendly_gws_error(str(e), "User", email)}', {'failed_in': 'Google Workspace', 'error': str(e)[:300]})
        created_in = 'Google Workspace'

    # Group membership is added in Google now; Active Directory groups follow on the next sync.
    # A failed membership does not undo the user, but it is reported.
    added_groups, group_problems = [], []
    for group_email in groups:
        try:
            gws.add_user_to_group(email, group_email)
            added_groups.append(group_email)
        except Exception as group_error:
            group_problems.append(group_email)
            print(f"[WARN] Failed to add {email} to {group_email}: {group_error}")

    cache.user_created(email, first_name, last_name, org_unit_path, added_groups)
    text = f'User {email} created in {created_in}.'
    if group_problems:
        text += ' These groups could not be joined, add them from Edit User: ' + ', '.join(group_problems) + '.'
    return 200, {'success': True, 'message': text, 'groupProblems': group_problems}, 'success', {
        'firstName': first_name, 'lastName': last_name, 'groups': added_groups, 'created_in': created_in}


def gws_update_user(gws, ad, cache, email, data):
    """Update a user in Google (name, password, OU, groups); the password also goes to the paired AD."""
    warnings = []
    try:
        current = gws.get_user(email)
        if current is None:
            return 404, {'error': 'User not found'}, 'failed', {'error': 'not found'}
        fallback_first_name = data.get('firstName') or current.get('firstName', '')
        fallback_last_name = data.get('lastName') or current.get('lastName', '')
        fallback_full_name = current.get('fullName') or f"{fallback_first_name} {fallback_last_name}".strip()
        fallback_org_unit_path = current.get('orgUnitPath', '/')

        updates, ad_updates = {}, {}
        if isinstance(data.get('firstName'), str) and data.get('firstName'):
            updates['firstName'] = ad_updates['firstName'] = data['firstName']
        if isinstance(data.get('lastName'), str) and data.get('lastName'):
            updates['lastName'] = ad_updates['lastName'] = data['lastName']
        if isinstance(data.get('password'), str) and data.get('password'):
            updates['password'] = ad_updates['password'] = data['password']
        # OU change: Google only. AD is moved to match at the next sync (OU mirroring in sync_engine.py)
        new_org_unit_path = data.get('orgUnitPath')
        if isinstance(new_org_unit_path, str) and new_org_unit_path and new_org_unit_path != fallback_org_unit_path:
            updates['orgUnitPath'] = new_org_unit_path

        if updates:
            gws.update_user(email, updates)
            cache.user_updated(email, first_name=updates.get('firstName'), last_name=updates.get('lastName'),
                               org_unit_path=updates.get('orgUnitPath'))

        # Update the user in AD, or create them there first if they don't exist
        # yet, so Google and AD never end up with different passwords
        if ad_updates and ad is not None:
            success, error = ad.update_user(email, ad_updates)
            if not success and error and 'not found' in error.lower():
                print(f"[INFO] {email} not found in AD - creating so password stays in sync")
                created, _temp, create_error = ad.create_user(
                    email, fallback_first_name, fallback_last_name, fallback_full_name, fallback_org_unit_path, '')
                if created:
                    if 'password' in ad_updates:
                        set_success, set_error = ad.update_user(email, {'password': ad_updates['password']})
                        if not set_success:
                            warnings.append(f"Created {email} in AD but failed to set matching password: {set_error}")
                else:
                    warnings.append(f"Failed to create {email} in AD: {create_error}")
            elif not success:
                warnings.append(f"Updated in GWS, but failed to update in AD: {error}")

        # Group membership: Google only; AD follows at the next sync.
        # Left out of the request means "no change", never "remove from every group".
        new_groups = data.get('groups')
        if new_groups is not None:
            wanted = _by_lower(_str_list(new_groups))
            current_groups = gws.get_group_members_for_user(email) or []
            have = _by_lower(current_groups)
            final_groups = set(current_groups)
            for low, group_email in wanted.items():
                if low not in have:
                    try:
                        gws.add_group_member(group_email, email)
                        final_groups.add(group_email)
                    except Exception as e:
                        warnings.append(f"Could not add {email} to group {group_email}: {e}")
            for low, group_email in have.items():
                if low not in wanted:
                    try:
                        gws.remove_group_member(group_email, email)
                        final_groups.discard(group_email)
                    except Exception as e:
                        warnings.append(f"Could not remove {email} from group {group_email}: {e}")
            cache.user_groups_changed(email, final_groups)

        for w in warnings:
            print(f"[WARN] {w}")
        return 200, {'success': True, 'message': f'User {email} updated successfully', 'warnings': warnings}, \
            ('success' if not warnings else 'partial'), {
                'firstName': data.get('firstName'), 'lastName': data.get('lastName'),
                'passwordChanged': bool(data.get('password')), 'groupsUpdated': bool(data.get('groups')),
                'warnings': warnings}
    except Exception as e:
        error_str = str(e)
        friendly = error_str
        if 'Invalid Password' in error_str:
            friendly = 'Password does not meet requirements. Use at least 8 chars with uppercase, lowercase, number, and special char.'
        elif 'duplicate' in error_str.lower():
            friendly = 'Could not update - resource conflict'
        return 400, {'error': friendly}, 'failed', {'error': error_str}


def gws_delete_user(gws, cache, email):
    try:
        gws.delete_user(email)
        cache.user_deleted(email)
        return 200, {'success': True, 'message': f'User {email} deleted'}, 'success', None
    except Exception as e:
        return 500, {'error': str(e)}, 'failed', {'error': str(e)}


def gws_create_group(gws, ad, cache, data):
    email = _s(data, 'email')
    name = _s(data, 'name')
    description = _s(data, 'description')
    if not all([email, name]):
        return 400, {'error': 'Missing required fields (group email and name)'}, None, None
    if ad is not None:
        sam_name = ad.sanitize_samaccountname(name.replace(' ', ''))
        ok, message, details = create_in_both(
            'Group', email, lambda: ad.create_group(name, description),
            lambda: gws.create_group(email, name, description), lambda: ad.delete_group(sam_name))
        if not ok:
            return 400, {'error': message}, 'failed', details
        created_in = 'Active Directory and Google Workspace'
    else:
        try:
            gws.create_group(email, name, description)
        except Exception as e:
            return 400, {'error': f'Not created. {friendly_gws_error(str(e), "Group", email)}'}, 'failed', {'error': str(e)[:300]}
        created_in = 'Google Workspace'
    cache.group_created(email, name, description)
    return 200, {'success': True, 'message': f'Group {email} created in {created_in}.'}, 'success', {
        'name': name, 'description': description, 'created_in': created_in}


def gws_update_group(gws, cache, email, data):
    try:
        warnings = []
        updates = {k: data.get(k) for k in ('name', 'description') if isinstance(data.get(k), str) and data.get(k)}
        if updates:
            gws.update_group(email, updates)
            cache.group_updated(email, updates.get('name'), updates.get('description'))
        new_members = data.get('members')
        if new_members is not None:
            new_members = _str_list(new_members)
            wanted = _by_lower(new_members)               # emails match whatever their case
            current_members = cache.snapshot()['group_members_map'].get(email, [])
            have = _by_lower(current_members)
            final_members = list(current_members)
            for low, member_email in wanted.items():
                if low not in have:
                    try:
                        gws.add_group_member(email, member_email)
                        final_members.append(member_email)
                    except Exception as e:
                        warnings.append(f"Could not add {member_email} to this group: {e}")
            for low, member_email in have.items():
                if low not in wanted:
                    try:
                        gws.remove_group_member(email, member_email)
                        final_members.remove(member_email)
                    except Exception as e:
                        warnings.append(f"Could not remove {member_email} from this group: {e}")
            cache.group_members_changed(email, final_members)
        return 200, {'success': True, 'message': f'Group {email} updated', 'warnings': warnings}, \
            ('success' if not warnings else 'partial'), {**updates, 'membersUpdated': new_members is not None, 'warnings': warnings}
    except Exception as e:
        return 500, {'error': str(e)}, 'failed', {'error': str(e)}


def gws_delete_group(gws, cache, email):
    try:
        gws.delete_group(email)
        cache.group_deleted(email)
        return 200, {'success': True, 'message': f'Group {email} deleted'}, 'success', None
    except Exception as e:
        return 500, {'error': str(e)}, 'failed', {'error': str(e)}


# ---------------------------------------------------------------------------
# Active Directory, written directly (only when it is not a sync destination)
# ---------------------------------------------------------------------------
def ad_create_user(ad, data):
    email, first, last = _s(data, 'email'), _s(data, 'firstName'), _s(data, 'lastName')
    password, confirm = _s(data, 'password'), data.get('confirmPassword')
    if not all([email, first, last, password]):
        return 400, {'error': 'Missing required fields (email, first name, last name, password)'}, None, None
    if not isinstance(confirm, str) or confirm.strip() != password:
        return 400, {'error': 'The two passwords do not match. Nothing was created.'}, None, None
    if ad.has_user(email):
        return 400, {'error': f'Not created. {email} already exists in Active Directory.'}, 'failed', {'error': 'exists'}
    ok, _temp, error = ad.create_user(email, first, last, f'{first} {last}'.strip(), '/', '', password=password)
    if not ok:
        return 400, {'error': f'Not created. {error}'}, 'failed', {'error': error}
    return 200, {'success': True, 'message': f'User {email} created in Active Directory.'}, 'success', {'created_in': 'Active Directory'}


def ad_update_user(ad, email, data):
    updates = {k: data[k] for k in ('firstName', 'lastName', 'password') if isinstance(data.get(k), str) and data.get(k)}
    if not updates:
        return 400, {'error': 'Nothing to change.'}, None, None
    ok, error = ad.update_user(email, updates)
    if not ok:
        return 400, {'error': friendly_ad_error(error)}, 'failed', {'error': error}
    return 200, {'success': True, 'message': f'User {email} updated in Active Directory.', 'warnings': []}, 'success', {
        'passwordChanged': 'password' in updates, 'firstName': updates.get('firstName'), 'lastName': updates.get('lastName')}


def ad_delete_user(ad, email):
    ok, error = ad.delete_user(email)
    if not ok:
        return 400, {'error': friendly_ad_error(error)}, 'failed', {'error': error}
    return 200, {'success': True, 'message': f'User {email} deleted from Active Directory.'}, 'success', None


def ad_create_group(ad, data):
    name, description = _s(data, 'name'), _s(data, 'description')
    if not name:
        return 400, {'error': 'A group name is required.'}, None, None
    ok, error = ad.create_group(name, description)
    if not ok:
        return 400, {'error': f'Not created. {error}'}, 'failed', {'error': error}
    return 200, {'success': True, 'message': f'Group {ad.sanitize_samaccountname(name.replace(" ", ""))} created in Active Directory.'}, 'success', {'name': name}


def ad_update_group(ad, sam, data, current_members):
    warnings = []
    if isinstance(data.get('description'), str):
        ok, error = ad.update_group(sam, {'description': data['description'].strip() or ' '})
        if not ok:
            return 400, {'error': friendly_ad_error(error)}, 'failed', {'error': error}
    members = data.get('members')
    if members is not None:
        wanted = _by_lower(_str_list(members))            # emails match whatever their case
        have = _by_lower(current_members)
        for low, m in wanted.items():
            if low in have:
                continue
            ok, error = ad.add_group_member(sam, m)
            if not ok:
                warnings.append(f'Could not add {m}: {error}')
        for low, m in have.items():
            if low in wanted:
                continue
            ok, error = ad.remove_group_member(sam, m)
            if not ok:
                warnings.append(f'Could not remove {m}: {error}')
    return 200, {'success': True, 'message': f'Group {sam} updated in Active Directory.', 'warnings': warnings}, \
        ('success' if not warnings else 'partial'), {'membersUpdated': members is not None, 'warnings': warnings}


def ad_delete_group(ad, sam):
    ok, error = ad.delete_group(sam)
    if not ok:
        return 400, {'error': friendly_ad_error(error)}, 'failed', {'error': error}
    return 200, {'success': True, 'message': f'Group {sam} deleted from Active Directory.'}, 'success', None


def _inside(dn, base):
    return dn.strip().lower().endswith(',' + base.strip().lower())


def ad_create_ou(ad, parent_dn, name):
    base = ad.cfg['base_dn']
    name = name.strip() if isinstance(name, str) else ''
    if not name or len(name) > 64:
        return 400, {'error': 'Give the OU a name of 1 to 64 characters.'}, None, None
    if parent_dn is not None and not isinstance(parent_dn, str):
        return 400, {'error': 'The parent OU must be a distinguished name (text).'}, None, None
    parent_dn = (parent_dn or base).strip()
    if parent_dn.lower() != base.lower() and not _inside(parent_dn, base):
        return 400, {'error': 'The parent OU must be inside the base DN.'}, None, None
    dn, error = ad._ensure_ou_exists(name, parent_dn)
    if error:
        return 400, {'error': friendly_ad_error(error)}, 'failed', {'error': error}
    return 200, {'success': True, 'message': f'OU {name} is ready.', 'dn': dn}, 'success', {'dn': dn}


def ad_delete_ou(ad, dn):
    """Delete one EMPTY OU strictly inside the base DN (never the base, never recursive)."""
    base = ad.cfg['base_dn']
    dn = (dn or '').strip()
    if not dn or dn.lower() == base.lower() or not _inside(dn, base):
        return 400, {'error': 'Only OUs inside the base DN can be deleted, and never the base DN itself.'}, None, None
    rdn, _, parent = dn.partition(',')
    if rdn.strip().lower() == 'ou=domain controllers' and parent.strip().lower().startswith('dc='):
        return 400, {'error': 'The Domain Controllers OU is never deleted.'}, None, None
    try:
        contents = ad.get_ou_children(dn)
    except Exception as e:
        return 400, {'error': f'Could not check whether the OU is empty, so nothing was deleted. {str(e)[:200]}'}, 'failed', {'error': str(e)[:300]}
    if contents:
        return 400, {'error': f'The OU still holds {len(contents)} object(s). Only empty OUs can be deleted.'}, None, None
    ok, error = ad.delete_ou(dn)
    if not ok:
        return 400, {'error': friendly_ad_error(error)}, 'failed', {'error': error}
    return 200, {'success': True, 'message': 'OU deleted.'}, 'success', {'dn': dn}


# ---------------------------------------------------------------------------
# Reading across integrations
# ---------------------------------------------------------------------------
def _matches(text, q):
    return not q or q in text.lower()


def collect(kind, views, provider_for):
    """
    Records of one kind from each integration. Returns (rows, sources) where
    rows carry integration_id / provider and sources lists each integration's
    count or error. One failing integration never hides the others.
    """
    rows, sources = [], []
    for view in views:
        entry = {'id': view.id, 'name': view.name, 'provider': view.provider_type, 'count': 0, 'error': None,
                 'supported': True, 'kind_label': None}
        try:
            provider = provider_for(view)
            if kind == 'users':
                items = provider.list_users()
            elif kind == 'groups':
                items = provider.list_groups()
            else:
                if provider.supports(Cap.LIST_ADMIN_UNITS) and not provider.supports(Cap.LIST_OUS):
                    entry['kind_label'] = 'Administrative units'
                items = provider.list_ous()
            for it in items:
                d = it.to_dict()
                d['integration_id'] = view.id
                d['integration_name'] = view.name
                d['provider'] = view.provider_type
                rows.append(d)
            entry['count'] = len(items)
        except UnsupportedOperation as e:
            entry['supported'] = False
            entry['error'] = str(e)
        except (ProviderError, Exception) as e:
            entry['error'] = str(e)[:300]
        sources.append(entry)
    return rows, sources


def filter_rows(kind, rows, q='', ou='', status=''):
    q = (q or '').strip().lower()
    out = []
    for r in rows:
        if kind == 'users':
            text = ' '.join([r.get('display_name', ''), r.get('email', ''), r.get('ou', ''), ' '.join(r.get('groups', []))])
            if ou and r.get('ou') != ou:
                continue
            if status and r.get('status') != status:
                continue
        elif kind == 'groups':
            text = ' '.join([r.get('name', ''), r.get('email', ''), r.get('description', '')])
        else:
            text = ' '.join([r.get('name', ''), r.get('path', ''), r.get('id', '')])
        if _matches(text, q):
            out.append(r)
    return out


def match_keys(kind, r):
    """
    What makes two records in different directories the same object, the way the sync pairs them:
    users by email; groups by email, or by the name the sync gives a Google group in AD
    (spaces and special characters removed, at most 20 characters, case ignored);
    OUs by path below the root (Google '/Staff' is AD '/Staff' under the base DN).
    """
    if kind == 'users':
        email = (r.get('email') or '').strip().lower()
        return [email] if email else []
    if kind == 'groups':
        keys = []
        email = (r.get('email') or '').strip().lower()
        if email:
            keys.append(email)
        name = re.sub(r'[^A-Za-z0-9._-]', '', (r.get('name') or '').replace(' ', ''))[:20].lower()
        if name:
            keys.append('name:' + name)
        return keys
    if kind == 'ous' and r.get('kind', 'ou') == 'ou':
        path = (r.get('path') or '').strip()
        if path.startswith('/'):
            return ['path:' + (path.rstrip('/') or '/').lower()]
    return []


def merge_rows(kind, rows):
    """
    One row per user, group or OU across directories: records that share a match key
    (match_keys) are folded into the first one seen, which keeps its own fields and
    gains 'directories', the full record from each directory in order. Two records
    from the same directory are never folded together. Every row carries 'directories'.
    """
    out, by_key = [], {}
    for r in rows:
        keys = match_keys(kind, r)
        target = None
        for k in keys:
            row = by_key.get(k)
            if row is not None and all(d.get('integration_id') != r.get('integration_id') for d in row['directories']):
                target = row
                break
        if target is not None:
            target['directories'].append(dict(r))
        else:
            target = dict(r)
            target['directories'] = [dict(r)]
            out.append(target)
        for k in keys:
            by_key.setdefault(k, target)
    return out


def sort_rows(kind, rows, sort='name', direction='asc'):
    key = {'users': lambda r: (r.get('display_name') or '').lower(),
           'groups': lambda r: (r.get('name') or '').lower(),
           'ous': lambda r: ((r.get('path') or r.get('name') or '').lower())}[kind]
    if sort == 'email':
        key = lambda r: (r.get('email') or '').lower()          # noqa: E731
    elif sort == 'directory':
        key = lambda r: (r.get('integration_name') or '').lower()  # noqa: E731
    elif sort == 'status':
        key = lambda r: r.get('status') or ''                    # noqa: E731
    return sorted(rows, key=key, reverse=(direction == 'desc'))
