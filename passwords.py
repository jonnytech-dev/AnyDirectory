"""
passwords.py
============
The rules for a new password, kept in one place so setting, changing, and
resetting a password all follow the same rules.
"""

import re

MIN_LENGTH = 12
MAX_LENGTH = 128

# Words people pad with numbers or symbols to reach the length ("Password1234!").
# Kept offline on purpose: checking a password never sends it anywhere.
_COMMON_WORDS = {
    'password', 'passw0rd', 'p@ssword', 'p@ssw0rd', 'welcome', 'letmein', 'qwerty', 'qwertyuiop',
    'asdfghjkl', 'zxcvbnm', 'admin', 'administrator', 'changeme', 'iloveyou', 'monkey', 'dragon',
    'football', 'baseball', 'sunshine', 'princess', 'master', 'secret', 'login', 'default',
    'anydirectory', 'directory', 'google', 'workspace', 'activedirectory', 'summer', 'winter',
    'spring', 'autumn', 'january', 'december', 'trustno1', 'abc', 'abcd',
}


def _too_easy(password):
    """True for a password that is long but still among the first an attacker would try"""
    low = password.lower()
    if len(set(low)) <= 2:                                          # aaaaaaaaaaaa, abababababab
        return True
    codes = [ord(ch) for ch in low]
    steps = {b - a for a, b in zip(codes, codes[1:])}
    if steps <= {1} or steps <= {-1}:                               # 123456789012 is not, abcdefghijkl is
        return True
    if re.fullmatch(r'[0-9\W_]+', low):                             # only digits and symbols
        if len(set(low)) <= 4 or low in '0123456789' * 14 or low in '9876543210' * 14:
            return True
    core = re.sub(r'^[0-9\W_]+|[0-9\W_]+$', '', low)                # the word inside the padding
    return core in _COMMON_WORDS or (core == '' and len(set(low)) <= 4)


def check_new_password(password, confirm, username=''):
    """Returns a message saying what is wrong, or None if the password is fine"""
    if password != confirm:
        return 'The two passwords do not match.'
    if len(password) < MIN_LENGTH:
        return f'Use at least {MIN_LENGTH} characters.'
    if len(password) > MAX_LENGTH:
        return f'Use {MAX_LENGTH} characters or fewer.'
    if username and username.lower() in password.lower():
        return 'The password cannot contain the username.'
    if _too_easy(password):
        return 'That password is too easy to guess. Try a few unrelated words together.'
    return None
