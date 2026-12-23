"""
Defensive header checklist for systems YOU own.

Scope, in code and not just in the README: by default this only talks to
localhost / private addresses. A public host needs --i-own-this, which is
your explicit statement that you own it or have written permission.
It sends one plain GET and reads response headers. No payloads, no
brute force, no exploitation - it is a checklist, like checking your own
door locks.

Usage:
  python3 scanner.py http://localhost:8000
  python3 scanner.py https://your-own-domain.example --i-own-this
"""
import ipaddress, sys, urllib.request
from urllib.parse import urlparse

CHECKS = {
    "strict-transport-security": "HSTS missing (HTTPS sites should send it)",
    "content-security-policy": "CSP missing - XSS defence-in-depth",
    "x-content-type-options": "nosniff missing",
    "x-frame-options": "clickjacking header missing (or CSP frame-ancestors)",
    "referrer-policy": "referrer policy not set",
}


def is_local(host):
    if host in ("localhost",) or host.endswith(".local"):
        return True
    try:
        return ipaddress.ip_address(host).is_private or ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def scan(url, i_own_this=False):
    host = urlparse(url).hostname or ""
    if not is_local(host) and not i_own_this:
        raise SystemExit(f"Refusing {host}: not local. Re-run with --i-own-this "
                         "only for systems you own or may test in writing.")
    req = urllib.request.Request(url, headers={"User-Agent": "own-system-checklist/1.0"})
    with urllib.request.urlopen(req, timeout=10) as resp:
        headers = {k.lower(): v for k, v in resp.headers.items()}
        print(url, "->", resp.status)
    for name, advice in CHECKS.items():
        print(("  ok   " if name in headers else "  MISS ") + name +
              ("" if name in headers else f" - {advice}"))
    if "server" in headers:
        print("  note  Server header discloses:", headers["server"])


def password_strength(pw):
    """Rough entropy-style score for your own passwords. Local only."""
    score = min(len(pw), 20)
    score += 5 * sum(any(c.isupper() for c in pw) + any(c.islower() for c in pw)
                     + any(c.isdigit() for c in pw) + any(not c.isalnum() for c in pw) for _ in [0])
    label = "weak" if score < 18 else "okay" if score < 30 else "strong"
    return score, label


if __name__ == "__main__":
    args = [a for a in sys.argv[1:] if a != "--i-own-this"]
    if not args:
        print(__doc__); raise SystemExit(1)
    scan(args[0], "--i-own-this" in sys.argv)
