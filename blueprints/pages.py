"""
blueprints/pages.py
===================
The four main pages. Each is a thin HTML shell; the data comes from the JSON
API in api.py, which checks permissions on every call. Buttons a person may
not use are left out of the page, and the server refuses them anyway.
"""
from flask import Blueprint, abort, render_template, request

import mode
import permissions
from auth import get_current_user, login_required

bp = Blueprint('pages', __name__)


def _page(template, **context):
    user = get_current_user()
    flags = permissions.flags(user)
    caps = permissions.capabilities(user)
    data = {'can': flags, 'caps': caps, 'demo': mode.is_demo(), 'user': user.username}
    return render_template(template, user=user, can=flags, page_caps=caps, page_data=data, **context)


def render_overview():
    return _page('overview.html')


@bp.route('/overview', methods=['GET'])
@login_required
def overview():
    return render_overview()


@bp.route('/directory', methods=['GET'])
@login_required
def directory():
    return _page('directory.html')


# Messages after switching Demo / Live on the Integrations page (?notice=...)
MODE_NOTICES = {
    'now_live': ('success', 'Live mode is on. The app now reads and changes your real Google Workspace and Active Directory.'),
    'now_demo': ('success', 'Demo mode is on. The app uses sample data again and cannot change anything real.'),
    'demo_reset': ('success', 'Sample data was reset.'),
}


def render_integrations(mode_error=None, mode_results=None):
    """The Integrations page. Owners also get the Demo / Live panel at the top."""
    import config
    user = get_current_user()
    panel = None
    if permissions.can_manage_connection(user):
        panel = {'missing': config.missing_live_settings(), 'error': mode_error, 'results': mode_results,
                 'notice': MODE_NOTICES.get(request.args.get('notice'))}
    return _page('integrations.html', mode_panel=panel)


@bp.route('/integrations', methods=['GET'])
@login_required
def integrations():
    return render_integrations()


@bp.route('/activity', methods=['GET'])
@login_required
def activity():
    if not get_current_user().has_permission('view_activity'):
        abort(403)
    return _page('activity.html')
