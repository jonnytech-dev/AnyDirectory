"""Docker HEALTHCHECK: asks the app's /healthz on this container's own loopback address."""
import os
import ssl
import sys
import urllib.request

port = os.environ.get('ANYDIRECTORY_PORT', '4443')
scheme = 'https' if os.environ.get('USE_HTTPS', 'true').lower() == 'true' else 'http'
# Loopback inside the container only; the certificate is often self-signed and names the
# public host, so it is not checked for this local liveness probe.
ctx = ssl._create_unverified_context() if scheme == 'https' else None
try:
    with urllib.request.urlopen(f'{scheme}://127.0.0.1:{port}/healthz', timeout=4, context=ctx) as r:
        sys.exit(0 if r.status == 200 else 1)
except Exception:
    sys.exit(1)
