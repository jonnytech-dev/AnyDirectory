"""
wsgi.py
=======
Entry point for a production web server (gunicorn, as the Docker image uses):

    gunicorn -c docker/gunicorn.conf.py wsgi:application

One process serves both sites, as `python app.py` does: the admin app on
ANYDIRECTORY_PORT (default 4443) and the self-service password reset page on
RESET_PORTAL_PORT (default 8443). Which one answers is decided by the port the
connection actually arrived on: gunicorn takes SERVER_PORT from the listening
socket, never from the Host header, so nobody can reach the admin pages
through the reset port by sending a different Host. Any other port gets 404.

`python app.py` (the built-in server) still works for Windows and local use.
"""
import os

import paths
from app import app as admin_app
import reset_portal

ADMIN_PORT = str(paths.env('PORT', '4443'))
RESET_PORT = str(os.environ.get('RESET_PORTAL_PORT', '8443'))
RESET_ON = os.environ.get('RESET_PORTAL', 'true').lower() not in ('false', '0', 'no', 'off')

if RESET_ON and RESET_PORT == ADMIN_PORT:
    raise SystemExit('[ERROR] RESET_PORTAL_PORT must differ from ANYDIRECTORY_PORT')

portal_app = reset_portal.create_app() if RESET_ON else None


def _not_found(environ, start_response):
    start_response('404 Not Found', [('Content-Type', 'text/plain; charset=utf-8'), ('Cache-Control', 'no-store')])
    return [b'Not found']


def application(environ, start_response):
    port = str(environ.get('SERVER_PORT', ''))
    if port == ADMIN_PORT:
        return admin_app(environ, start_response)
    if portal_app is not None and port == RESET_PORT:
        return portal_app(environ, start_response)
    return _not_found(environ, start_response)
