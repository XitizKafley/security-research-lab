#!/usr/bin/env python3
"""
Security lab CLI. Run it against systems you own. Period.

  python3 tools.py headers  http://localhost:8000
  python3 tools.py subdomains your-domain.example --i-own-this
  python3 tools.py ports    127.0.0.1 22,80,443,8000
  python3 tools.py password 'correct horse battery staple'
  python3 tools.py logs     access.log
  python3 tools.py url      'http://paypa1-secure-login.example/verify'

Stdlib only. No install step. Legal scope is enforced: ports = localhost/
private only; headers/subdomains on public hosts need --i-own-this.
"""
import argparse, collections, ipaddress, re, socket, sys
from urllib.parse import urlparse
from scanner import scan, password_strength, is_local

WORDLIST = ["www","api","app","admin","mail","dev","staging","test","blog","shop","auth","cdn","docs","status"]


def subdomains(domain, i_own_this):
    if not i_own_this:
        raise SystemExit("Refusing: pass --i-own-this for a domain you own or may test in writing.")
    for word in WORDLIST:
        host = f"{word}.{domain}"
        try:
            print(host, "->", socket.gethostbyname(host))
        except socket.gaierror:
            pass


def ports(host, port_list):
    if not is_local(host):
        raise SystemExit("Refusing: port scan is localhost/private only.")
    for port in port_list:
        with socket.socket() as s:
            s.settimeout(0.4)
            print(port, "open" if s.connect_ex((host, port)) == 0 else "closed")


def analyse_logs(path):
    ips, statuses, paths = collections.Counter(), collections.Counter(), collections.Counter()
    pattern = re.compile(r'^(\S+) .*"(\w+) ([^ "]+) [^"]*" (\d{3})')
    for line in open(path, errors="ignore"):
        m = pattern.search(line)
        if m:
            ips[m.group(1)] += 1; paths[m.group(3)] += 1; statuses[m.group(4)] += 1
    print("top IPs", ips.most_common(5))
    print("statuses", dict(statuses))
    print("top paths", paths.most_common(5))
    print("4xx/5xx share:", sum(v for k, v in statuses.items() if k[0] in "45"), "of", sum(statuses.values()))


def check_url(url):
    """Offline phishing heuristics. A score, not a verdict."""
    u, host, flags = urlparse(url), (urlparse(url).hostname or ""), []
    if u.scheme != "https": flags.append("not https")
    if re.fullmatch(r"[\d.]+", host): flags.append("raw IP host")
    if host.count("-") >= 2: flags.append("hyphen-heavy host")
    if len(host.split(".")) > 3: flags.append("deep subdomain chain")
    for brand in ["paypal","apple","google","amazon","microsoft","bank"]:
        if brand in host and not host.endswith(brand + ".com"):
            flags.append(f"brand '{brand}' in a non-official host")
    if any(w in url.lower() for w in ["verify","login","secure","update","confirm"]):
        flags.append("urgency/credential wording in URL")
    print("risk flags:", flags or "none found by these heuristics")
    return flags


def main():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)
    for name in ["headers","subdomains","ports","password","logs","url"]:
        sp = sub.add_parser(name); sp.add_argument("target"); sp.add_argument("extra", nargs="?")
        sp.add_argument("--i-own-this", action="store_true")
    a = p.parse_args()
    if a.cmd == "headers": scan(a.target, a.i_own_this)
    elif a.cmd == "subdomains": subdomains(a.target, a.i_own_this)
    elif a.cmd == "ports": ports(a.target, [int(x) for x in (a.extra or "22,80,443").split(",")])
    elif a.cmd == "password": print(password_strength(a.target))
    elif a.cmd == "logs": analyse_logs(a.target)
    elif a.cmd == "url": check_url(a.target)


if __name__ == "__main__":
    main()
