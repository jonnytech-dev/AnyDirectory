#!/bin/sh
# AnyDirectory container start-up. Prepares /data and /certs on first run, then runs the app.
set -eu

# Secrets may come from Docker/Compose secrets files instead of plain variables.
# (The app and the command-line tools also read SECRETS_KEY_FILE themselves, see
# paths.py, so `docker compose exec anydirectory python reset_2fa.py ...` works.)
# A file is used only when it is a real, non-empty file (an emptied password file means "not set").
if [ -z "${SECRETS_KEY:-}" ] && [ -n "${SECRETS_KEY_FILE:-}" ] && [ -f "${SECRETS_KEY_FILE}" ] && [ -s "${SECRETS_KEY_FILE}" ]; then
    SECRETS_KEY="$(cat "${SECRETS_KEY_FILE}")"
    export SECRETS_KEY
fi
if [ -z "${ANYDIRECTORY_OWNER_PASSWORD:-}" ] && [ -n "${ANYDIRECTORY_OWNER_PASSWORD_FILE:-}" ] && [ -f "${ANYDIRECTORY_OWNER_PASSWORD_FILE}" ] && [ -s "${ANYDIRECTORY_OWNER_PASSWORD_FILE}" ]; then
    ANYDIRECTORY_OWNER_PASSWORD="$(cat "${ANYDIRECTORY_OWNER_PASSWORD_FILE}")"
    export ANYDIRECTORY_OWNER_PASSWORD
fi

if [ -z "${SECRETS_KEY:-}" ] && [ ! -f "${ANYDIRECTORY_DATA_DIR}/.env" ]; then
    echo "[ERROR] SECRETS_KEY is not set. Generate one with:" >&2
    echo "        docker run --rm --entrypoint python anydirectory -c \"from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())\"" >&2
    echo "        and pass it as SECRETS_KEY (or SECRETS_KEY_FILE). Keep it safe: it decrypts the settings." >&2
    exit 1
fi

# First run: create the encrypted settings with the Owner account (Demo mode).
if [ ! -f "${ANYDIRECTORY_DATA_DIR}/secrets.json.enc" ]; then
    if [ -z "${ANYDIRECTORY_OWNER_USERNAME:-}" ] || [ -z "${ANYDIRECTORY_OWNER_PASSWORD:-}" ]; then
        echo "[ERROR] First run: set ANYDIRECTORY_OWNER_USERNAME and ANYDIRECTORY_OWNER_PASSWORD (or _FILE)" >&2
        echo "        to create the Owner account. They are only read once; empty the password file afterwards." >&2
        exit 1
    fi
    python /app/setup_secrets.py --non-interactive
fi
unset ANYDIRECTORY_OWNER_PASSWORD ANYDIRECTORY_OWNER_PASSWORD_FILE

# HTTPS: use the certificate in /certs; make a self-signed one if there is none.
if [ ! -f "${ANYDIRECTORY_CERT_DIR}/cert.pem" ] || [ ! -f "${ANYDIRECTORY_CERT_DIR}/key.pem" ]; then
    if [ "${ANYDIRECTORY_SELF_SIGNED:-true}" = "true" ]; then
        python /app/generate_cert.py --hostname "${ANYDIRECTORY_HOSTNAME:-anydirectory.local}" --if-missing
    else
        echo "[ERROR] No cert.pem / key.pem in ${ANYDIRECTORY_CERT_DIR}, and ANYDIRECTORY_SELF_SIGNED is not true." >&2
        exit 1
    fi
fi

exec "$@"
