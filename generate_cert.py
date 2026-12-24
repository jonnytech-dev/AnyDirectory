#!/usr/bin/env python3
"""
generate_cert.py
=================
One-time script to generate a self-signed certificate for HTTPS.

Run this ONCE:
    python generate_cert.py

Creates cert.pem and key.pem next to this script. Set USE_HTTPS=true
in your .env file to have app.py use them.

This is a SELF-SIGNED certificate - browsers will show a security
warning the first time each admin visits the dashboard, since it
isn't issued by a trusted Certificate Authority. That's expected and
fine for an internal admin tool; each admin just needs to click
through the warning once (or, if you have Active Directory
Certificate Services set up, you could instead request a properly
trusted internal certificate there instead of using this script).
"""

from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from pathlib import Path
import datetime
import re
import ipaddress
import os
import sys

import paths
APP_ROOT = paths.CERT_DIR   # cert.pem / key.pem live here (next to app.py unless ANYDIRECTORY_DATA_DIR or ANYDIRECTORY_CERT_DIR is set)
APP_ROOT.mkdir(parents=True, exist_ok=True)

_NAME = re.compile(r'^(\*\.)?([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$')
_SHORT_NAME = re.compile(r'^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$')     # a one-word local name, like "nas"


def _is_ip(text):
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


def parse_hostnames(text, default):
    """
    "a.example.com, b.example.com" -> ['a.example.com', 'b.example.com'].
    The first name is the main one. Every name goes in the certificate, so one certificate
    works for all of them. Raises ValueError for anything that is not a plain host name.
    """
    names = [n.strip().lower() for n in (text or '').replace(';', ',').replace(' ', ',').split(',') if n.strip()]
    names = names or [default]
    for n in names:
        if not (_NAME.match(n) or _SHORT_NAME.match(n) or _is_ip(n)):
            raise ValueError(f"'{n}' is not a valid host name or IP address (example: anydirectory.example.com)")
    return list(dict.fromkeys(names))


def generate_self_signed_cert(hostname, ip_addresses=None, days_valid=825):
    """
    Generate a self-signed cert/key pair covering the given hostname
    (and optionally IP addresses, e.g. the server's own IP) so it's
    valid whether admins connect by name or by IP.
    """
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    hostnames = [hostname] if isinstance(hostname, str) else list(hostname)
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, hostnames[0]),
    ])

    # A name that is an IP address goes in as an IP address, so browsers accept it
    san_entries = [x509.IPAddress(ipaddress.ip_address(n)) if _is_ip(n) else x509.DNSName(n) for n in hostnames]
    if ip_addresses:
        for ip in ip_addresses:
            try:
                san_entries.append(x509.IPAddress(ipaddress.ip_address(ip)))
            except ValueError:
                print(f"[WARNING] '{ip}' isn't a valid IP address, skipping")

    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=days_valid))
        .add_extension(x509.SubjectAlternativeName(san_entries), critical=False)
        # A web server certificate, not a certificate authority: macOS and iOS refuse
        # one without these even after it is trusted
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.KeyUsage(digital_signature=True, key_encipherment=True, content_commitment=False,
                                     data_encipherment=False, key_agreement=False, key_cert_sign=False,
                                     crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
        .sign(key, hashes.SHA256())
    )

    return cert, key


def write_files(hostnames, ip_addresses):
    cert, key = generate_self_signed_cert(hostnames, ip_addresses)
    cert_path = APP_ROOT / "cert.pem"
    key_path = APP_ROOT / "key.pem"
    with open(cert_path, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    # The private key is readable by its owner only
    fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        ))
    return cert_path, key_path


def main():
    # Non-interactive, for containers and scripts:
    #   python generate_cert.py --hostname anydirectory.example.com[,reset.example.com] [--ip 10.0.0.5] [--if-missing]
    args = sys.argv[1:]
    if "--hostname" in args:
        def value(flag):
            return args[args.index(flag) + 1] if flag in args and args.index(flag) + 1 < len(args) else ""
        if "--if-missing" in args and (APP_ROOT / "cert.pem").exists() and (APP_ROOT / "key.pem").exists():
            print(f"[OK] A certificate already exists in {APP_ROOT}; left as is.")
            return
        try:
            hostnames = parse_hostnames(value("--hostname"), "anydirectory.local")
        except ValueError as e:
            print(f"[ERROR] {e}")
            sys.exit(2)
        ip = value("--ip").strip()
        cert_path, key_path = write_files(hostnames, [ip] if ip else [])
        print(f"[OK] Self-signed certificate for {', '.join(hostnames)} written to {cert_path.parent}")
        print("     Browsers will warn until you replace it with one from your own certificate authority.")
        return

    print("=" * 70)
    print("AnyDirectory - Self-Signed Certificate Generator")
    print("=" * 70)
    print()
    print("Type every name people will use, separated by commas. One certificate will cover all of them.")
    print("Example: anydirectory.example.com, reset.example.com")
    while True:
        try:
            hostnames = parse_hostnames(input("Host name(s) [anydirectory.example.com]: "), "anydirectory.example.com")
            break
        except ValueError as e:
            print(f"  {e}")
    hostname = hostnames[0]
    print("Names in the certificate: " + ", ".join(hostnames))

    ip_input = input("Also cover a specific IP address? (optional, press Enter to skip): ").strip()
    ip_addresses = [ip_input] if ip_input else []

    cert_path, key_path = write_files(hostnames, ip_addresses)

    print()
    print(f"[OK] Created {cert_path}")
    print(f"[OK] Created {key_path}")
    print()
    print("Next steps:")
    print("  1. Add USE_HTTPS=true to your .env file")
    print(f"  2. Restart the app - it will bind to port 443 and serve https://{hostname}")
    print("  3. Each admin's browser will show a security warning the first")
    print("     time they visit, since this cert isn't from a trusted CA -")
    print("     that's expected for a self-signed cert on an internal tool.")


if __name__ == "__main__":
    main()
