#!/usr/bin/env python3
"""Interactive Security Research Lab UI. One command, stdlib only.

    python3 app.py            # opens http://127.0.0.1:8765
    python3 app.py --no-browser --port 8765

Defensive scope, enforced server-side: ports = localhost/private only;
public headers/subdomains require an explicit ownership confirmation.
No deauthentication, handshake capture, or password cracking.
"""
import argparse, collections, contextlib, io, ipaddress, json, re, socket, webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parent
SECURITY_HEADERS = ["Content-Security-Policy", "Strict-Transport-Security",
    "X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy",
    "Permissions-Policy", "Cross-Origin-Opener-Policy"]
EXTENDED = ["www", "api", "app", "admin", "mail", "dev", "staging", "test", "blog",
    "shop", "auth", "cdn", "docs", "status", "portal", "vpn", "git", "ci", "beta",
    "demo", "support", "help", "static", "assets", "media", "files", "db", "internal",
    "old", "new"]


def is_local_host(host):
    host = (host or "").strip().lower().strip("[]")
    if host in ("localhost", "::1") or host.endswith(".local"):
        return True
    try:
        ip = ipaddress.ip_address(host)
        return ip.is_loopback or ip.is_private or ip.is_link_local
    except ValueError:
        return False


def parse_ports(text):
    ports = []
    for part in str(text or "").replace(" ", "").split(","):
        if not part:
            continue
        if "-" in part:
            a, b = part.split("-", 1)
            ports.extend(range(int(a), int(b) + 1))
        else:
            ports.append(int(part))
    ports = sorted(set(ports))
    if not ports or len(ports) > 100 or ports[0] < 1 or ports[-1] > 65535:
        raise ValueError("Choose 1-100 valid ports (1-65535).")
    return ports


def password_result(pw):
    pw = str(pw or "")
    score = min(40, len(pw) * 2)
    score += 10 if re.search(r"[a-z]", pw) else 0
    score += 10 if re.search(r"[A-Z]", pw) else 0
    score += 10 if re.search(r"\d", pw) else 0
    score += 15 if re.search(r"[^A-Za-z0-9]", pw) else 0
    words = len(pw.strip().split()) if pw.strip() else 0
    score += 15 if words >= 4 else 0
    if re.match(r"(?i)(password|123456|qwerty|letmein)", pw):
        score = min(score, 15)
    score = min(100, score)
    verdict = "strong" if score >= 75 else "moderate" if score >= 45 else "weak"
    return {"title": "Password strength",
        "summary": f"{verdict.capitalize()} pattern. Longer unique passphrases + MFA win.",
        "metrics": [{"label": "Score / 100", "value": score,
                     "tone": "ok" if score >= 75 else "warn" if score >= 45 else "bad"},
                    {"label": "Characters", "value": len(pw)},
                    {"label": "Words", "value": words}],
        "recommendations": ["Use a unique password per site (password manager)",
                            "Enable MFA / passkeys where available",
                            "Never reuse a password you typed into a demo"]}


def url_result(url):
    from tools import check_url
    u = urlparse(str(url or ""))
    if u.scheme not in ("http", "https") or not u.hostname:
        raise ValueError("Enter a valid URL, including https://")
    with contextlib.redirect_stdout(io.StringIO()):
        flags = check_url(str(url))
    return {"title": "Phishing URL heuristics",
        "summary": "Treat with suspicion; verify via the official app/site." if flags
                   else "No flags from these heuristics (not a safety guarantee).",
        "metrics": [{"label": "Risk flags", "value": len(flags),
                     "tone": "bad" if flags else "ok"},
                    {"label": "Host", "value": u.hostname},
                    {"label": "Scheme", "value": u.scheme}],
        "flags": flags or ["No heuristic flags found"]}


def logs_result(text, top=5):
    top = max(1, min(50, int(top or 5)))
    ips, statuses, paths = collections.Counter(), collections.Counter(), collections.Counter()
    pattern = re.compile(r'^(\S+) .*"(\w+) ([^ "]+) [^"]*" (\d{3})')
    for line in str(text or "").splitlines():
        m = pattern.search(line)
        if m:
            ips[m.group(1)] += 1; paths[m.group(3)] += 1; statuses[m.group(4)] += 1
    total = sum(statuses.values())
    errors = sum(v for k, v in statuses.items() if k[0] in "45")
    return {"title": "Log analysis",
        "summary": f"Parsed {total} requests; {errors} were 4xx/5xx." if total
                   else "No parseable lines. Try the sample logs.",
        "metrics": [{"label": "Requests", "value": total},
                    {"label": "4xx/5xx", "value": errors, "tone": "warn" if errors else "ok"},
                    {"label": "Unique IPs", "value": len(ips)}],
        "rows": [{"path": p, "count": c} for p, c in paths.most_common(top)],
        "recommendations": [f"Top IP {ip}: {c} requests" for ip, c in ips.most_common(top)]
            + [f"Status {s}: {c}" for s, c in sorted(statuses.items())]}


def grade_headers(present):
    n = len(present)
    return "A" if n >= 6 else "B" if n >= 5 else "C" if n >= 3 else "D" if n >= 1 else "F"


def headers_result(url, i_own_this):
    u = urlparse(str(url or ""))
    if u.scheme not in ("http", "https") or not u.hostname:
        raise ValueError("Enter a valid URL, including http:// or https://")
    if not is_local_host(u.hostname) and not i_own_this:
        raise ValueError("Confirm you own this site before checking a public host.")
    req = Request(str(url), headers={"User-Agent": "security-research-lab/1.0"})
    with urlopen(req, timeout=8) as resp:
        found = {k.lower(): v for k, v in resp.headers.items()}
        status = resp.status
    rows, present = [], []
    for h in SECURITY_HEADERS:
        ok = h.lower() in found
        if ok:
            present.append(h)
        rows.append({"header": h, "status": "present" if ok else "missing",
                     "value": found.get(h.lower(), "")[:120]})
    missing = [r["header"] for r in rows if r["status"] == "missing"]
    return {"title": "Security headers",
        "summary": f"HTTP {status} from {u.hostname}. Grade {grade_headers(present)}.",
        "metrics": [{"label": "Grade", "value": grade_headers(present)},
                    {"label": "Present", "value": f"{len(present)} / {len(SECURITY_HEADERS)}"},
                    {"label": "HTTP status", "value": status}],
        "rows": rows,
        "recommendations": [f"Add {h}" for h in missing] or ["All checked headers present. Review values, not just presence."]}


def ports_result(host, ports_text, timeout=0.4):
    host = str(host or "").strip()
    if not is_local_host(host):
        raise ValueError("Port checks are localhost/private only.")
    timeout = max(0.1, min(3.0, float(timeout or 0.4)))
    rows = []
    for port in parse_ports(ports_text):
        with socket.socket() as s:
            s.settimeout(timeout)
            rows.append({"port": port, "state": "open" if s.connect_ex((host, port)) == 0 else "closed"})
    open_ports = [r["port"] for r in rows if r["state"] == "open"]
    return {"title": "Localhost ports",
        "summary": f"{len(open_ports)} open of {len(rows)} checked on {host}.",
        "metrics": [{"label": "Open", "value": len(open_ports)},
                    {"label": "Checked", "value": len(rows)},
                    {"label": "Host", "value": host}],
        "rows": rows,
        "recommendations": ["Close services you do not use",
                            "Bind dev servers to 127.0.0.1, not 0.0.0.0"]}


def subdomains_result(domain, i_own_this, wordlist="common"):
    domain = str(domain or "").strip().lower().rstrip(".")
    if not re.fullmatch(r"[a-z0-9.-]+\.[a-z]{2,}", domain):
        raise ValueError("Enter a domain like example.com")
    if not i_own_this:
        raise ValueError("Confirm you own this domain first.")
    from tools import WORDLIST
    words = EXTENDED if wordlist == "extended" else WORDLIST
    rows = []
    for word in words:
        host = f"{word}.{domain}"
        try:
            rows.append({"host": host, "resolves_to": socket.gethostbyname(host)})
        except (socket.gaierror, UnicodeError):
            pass
    return {"title": "Own-domain subdomains",
        "summary": f"{len(rows)} of {len(words)} common names resolve for {domain}.",
        "metrics": [{"label": "Found", "value": len(rows)},
                    {"label": "Checked", "value": len(words)}],
        "rows": rows,
        "recommendations": ["Remove stale DNS records (subdomain-takeover risk)",
                            "Protect admin/staging hosts with auth + MFA"]}


def wifi_result(mode="demo", lan=True):
    import wifi_audit
    if mode == "own":
        networks = wifi_audit.scan_networks() or []
        demo = False
        if not networks:
            return {"title": "WiFi audit", "demo": False,
                "summary": "No networks returned. Your OS may need WiFi/location permission, or nmcli/airport/netsh is unavailable. Try Demo data to preview the report.",
                "metrics": [{"label": "Networks", "value": 0}], "rows": [],
                "recommendations": ["Enable WiFi and location permission for your terminal",
                                    "Linux: install NetworkManager (nmcli); Windows: netsh is built in"]}
    else:
        networks, demo = [{"ssid": "HomeNet", "security": "WPA3", "signal": 82, "channel": 6}, {"ssid": "HomeNet-5G", "security": "WPA2", "signal": 64, "channel": 44}, {"ssid": "GuestOpen", "security": "OPEN", "signal": 41, "channel": 1}], True
    rows = []
    for n in networks:
        sec = str(n.get("security", "?"))
        risk = "high" if sec.upper() in ("OPEN", "WEP", "NONE", "--") else "low" if "WPA3" in sec.upper() else "medium"
        rows.append({"ssid": n.get("ssid", "(hidden)"), "security": sec,
                     "signal": f"{n.get('signal', '?')}%", "channel": n.get("channel", "?"),
                     "risk": risk})
    tips = []
    try:
        tips = list(wifi_audit.HARDENING)
    except Exception:
        pass
    if lan:
        try:
            inv = wifi_audit.lan_inventory()
            if inv:
                tips.append(f"Own-LAN inventory: {inv}")
        except Exception:
            pass
    return {"title": "WiFi audit", "demo": demo,
        "summary": "Sample data." if demo else "Networks visible to this machine. Audit only your own.",
        "metrics": [{"label": "Networks", "value": len(rows)},
                    {"label": "High risk", "value": sum(r["risk"] == "high" for r in rows), "tone": "bad"},
                    {"label": "WPA3", "value": sum("WPA3" in r["security"].upper() for r in rows), "tone": "ok"}],
        "rows": rows,
        "recommendations": tips or ["Prefer WPA3", "Disable WPS", "Change default router credentials"]}


ROUTES = {
    "wifi": lambda d: wifi_result(d.get("mode", "demo"), bool(d.get("lan", True))),
    "headers": lambda d: headers_result(d.get("url"), bool(d.get("i_own_this"))),
    "ports": lambda d: ports_result(d.get("host"), d.get("ports"), d.get("timeout", 0.4)),
    "password": lambda d: password_result(d.get("password")),
    "logs": lambda d: logs_result(d.get("text"), d.get("top", 5)),
    "url": lambda d: url_result(d.get("url")),
    "subdomains": lambda d: subdomains_result(d.get("domain"), bool(d.get("i_own_this")), d.get("wordlist", "common")),
}


class Handler(BaseHTTPRequestHandler):
    def _send(self, code, body, ctype):
        data = body if isinstance(body, bytes) else body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            page = ROOT / "docs" / "index.html"
            if page.exists():
                return self._send(200, page.read_bytes(), "text/html; charset=utf-8")
            return self._send(500, "docs/index.html missing", "text/plain")
        if self.path == "/api/health":
            return self._send(200, json.dumps({"ok": True, "tools": sorted(ROUTES)}), "application/json")
        return self._send(404, json.dumps({"error": "not found"}), "application/json")

    def do_POST(self):
        name = self.path.removeprefix("/api/").strip("/")
        if name not in ROUTES:
            return self._send(404, json.dumps({"error": "unknown tool"}), "application/json")
        try:
            length = min(int(self.headers.get("Content-Length", 0)), 1_000_000)
            data = json.loads(self.rfile.read(length) or b"{}")
            result = ROUTES[name](data)
            return self._send(200, json.dumps(result), "application/json")
        except (ValueError, TypeError) as e:
            return self._send(400, json.dumps({"error": str(e)}), "application/json")
        except Exception as e:
            return self._send(502, json.dumps({"error": f"{type(e).__name__}: {e}"}), "application/json")

    def log_message(self, *args):
        pass


def main():
    p = argparse.ArgumentParser(description="Security Research Lab interactive UI")
    p.add_argument("--port", type=int, default=8765)
    p.add_argument("--no-browser", action="store_true")
    a = p.parse_args()
    server = ThreadingHTTPServer(("127.0.0.1", a.port), Handler)
    url = f"http://127.0.0.1:{a.port}"
    print(f"Security Research Lab UI: {url}  (Ctrl+C to stop)")
    if not a.no_browser:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("Stopped.")


if __name__ == "__main__":
    main()
