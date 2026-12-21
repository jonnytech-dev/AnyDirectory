"""
Gunicorn settings for the AnyDirectory container (see wsgi.py).

One worker process with several threads, on purpose: the app keeps some state in
memory (the directory cache, the "a sync is already running" guard, sign-in and
reset-code rate limits, Demo sample data), and that must be shared by every
request. More threads give concurrency without splitting that state.
"""
import os
import ssl

import gunicorn.http.wsgi

_admin = os.environ.get('ANYDIRECTORY_PORT', os.environ.get('GWS2AD_PORT', '4443'))
_reset = os.environ.get('RESET_PORTAL_PORT', '8443')
_reset_on = os.environ.get('RESET_PORTAL', 'true').lower() not in ('false', '0', 'no', 'off')
_host = os.environ.get('ANYDIRECTORY_HOST', '0.0.0.0')
_certs = os.environ.get('ANYDIRECTORY_CERT_DIR', '/certs')

bind = [f'{_host}:{_admin}'] + ([f'{_host}:{_reset}'] if _reset_on else [])
certfile = os.path.join(_certs, 'cert.pem')     # HTTPS on both ports; the entrypoint makes sure these exist
keyfile = os.path.join(_certs, 'key.pem')

workers = 1
worker_class = 'gthread'
threads = int(os.environ.get('ANYDIRECTORY_THREADS', '8'))
timeout = 300                 # a large sync preview or apply can take minutes
graceful_timeout = 30
keepalive = 5
limit_request_line = 8190
limit_request_fields = 100
forwarded_allow_ips = ''      # trust no X-Forwarded-* headers unless a proxy is configured
worker_tmp_dir = '/tmp'       # the root filesystem is read-only; /tmp is a tmpfs

accesslog = '-'
errorlog = '-'
loglevel = 'info'
# Path only, no query string: searches can contain names and email addresses
access_log_format = '%(h)s "%(m)s %(U)s" %(s)s %(B)s %(M)sms'

# Do not announce the server software or version
gunicorn.http.wsgi.SERVER = 'web'


def ssl_context(conf, default_ssl_context_factory):
    context = default_ssl_context_factory()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context


def when_ready(server):
    shown = 'localhost' if _host in ('0.0.0.0', '127.0.0.1') else _host
    server.log.info(f'[OK] Open https://{shown}:{_admin}')
    if _reset_on:
        server.log.info(f'[OK] Password reset page: https://{shown}:{_reset}')
