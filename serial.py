"""
serial.py
=========
One request at a time per account for the checks that count wrong attempts
or use a single-use code (a password, a 6-digit code, a recovery code, a
reset code). Without it, many requests sent at once could all be checked
before any of them was counted, getting past the lockout, or could use the
same code twice.

The app runs as one process (gunicorn with one worker, or `python app.py`),
so a lock in memory covers every request. A fixed set of locks is shared by
hashing the key, so memory never grows however many names are tried.
Callers re-read the account from the database inside the lock.
"""
import threading
import zlib
from contextlib import contextmanager

_STRIPES = [threading.RLock() for _ in range(64)]


@contextmanager
def one_at_a_time(*key):
    lock = _STRIPES[zlib.crc32(repr(key).encode('utf-8')) % len(_STRIPES)]
    _give_back_db_connection()
    with lock:
        yield


def _give_back_db_connection():
    """
    A request about to wait hands its database connection back first. Otherwise
    many waiting requests could hold every pooled connection while the one doing
    the check needs one to finish, and all of them would stall. Only when nothing
    is waiting to be saved: the objects are simply read again afterwards.
    """
    try:
        from database import db
        s = db.session
        if not (s.new or s.dirty or s.deleted):
            s.rollback()
    except Exception:
        pass
