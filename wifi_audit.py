#!/usr/bin/env python3
"""
WiFi audit for YOUR OWN network. Defensive only.

  python3 wifi_audit.py                 # CLI report
  python3 wifi_audit.py --serve         # web UI at http://127.0.0.1:8765
  python3 wifi_audit.py --export report.json

Reads what your OS already exposes (nmcli on Linux, netsh on Windows,
airport on macOS where available) plus your own LAN ARP table.
No deauth. No handshake capture. No cracking. No joining other networks.
"""
import argparse, collections, json, platform, re, subprocess
from http.server import BaseHTTPRequestHandler, HTTPServer
from scanner import password_strength

HARDENING = [
    "WPA3 (or WPA2-AES minimum) - never WEP/TKIP/open on your own SSID",
    "Router admin password changed from default; remote admin OFF",
    "WPS disabled", "Firmware current", "Guest network isolated from LAN",
    "UPnP off unless a device genuinely needs it",
    "Strong unique WiFi passphrase (16+ chars) - audit it below",
]


def _run(cmd):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=15).stdout
    except Exception:
        return ""


def scan_networks():
    """Nearby SSIDs as the OS reports them. Empty list if OS blocks it."""
    system, nets = platform.system(), []
    if system == "Linux":
        out = _run(["nmcli","-t","-f","SSID,SIGNAL,CHAN,SECURITY","device","wifi","list"])
        for line in out.splitlines():
            parts = line.split(":")
            if len(parts) >= 4 and parts[0]:
                nets.append({"ssid": parts[0], "signal": parts[1], "channel": parts[2], "security": parts[3]})
    elif system == "Windows":
        out = _run(["netsh","wlan","show","networks","mode=bssid"])
        current = {}
        for line in out.splitlines():
            m = re.match(r"\s*SSID \d+ : (.+)", line)
            if m: current = {"ssid": m.group(1).strip()}; nets.append(current)
            for key, field in [("Signal","signal"),("Channel","channel"),("Authentication","security")]:
                if key in line and ":" in line: current[field] = line.split(":",1)[1].strip()
    return nets


def channel_congestion(nets):
    counts = collections.Counter(n.get("channel","?") for n in nets)
    return dict(sorted(counts.items(), key=lambda kv: -kv[1]))


def encryption_flags(nets):
    flags = []
    for n in nets:
        sec = (n.get("security") or "").upper()
        if not sec or "OPEN" in sec or sec == "--": flags.append(f"{n['ssid']}: open network")
        elif "WEP" in sec: flags.append(f"{n['ssid']}: WEP - broken, replace")
        elif "TKIP" in sec: flags.append(f"{n['ssid']}: TKIP - legacy, move to AES/WPA3")
        elif "WPA3" in sec: flags.append(f"{n['ssid']}: WPA3 - good")
    return flags


def lan_inventory():
    """Devices your machine already knows on your own LAN (ARP table)."""
    out = _run(["arp","-a"])
    return sorted(set(re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", out)))


def report():
    nets = scan_networks()
    return {"networks_seen": len(nets), "networks": nets,
            "channel_congestion": channel_congestion(nets),
            "encryption_flags": encryption_flags(nets),
            "own_lan_devices_from_arp": lan_inventory(),
            "router_hardening_checklist": HARDENING}


def serve():
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            data = report()
            rows = "".join(f"<tr><td>{n.get('ssid','')}</td><td>{n.get('signal','')}</td>"
                           f"<td>{n.get('channel','')}</td><td>{n.get('security','')}</td></tr>"
                           for n in data["networks"]) or "<tr><td colspan=4>No scan data from OS - run on your machine, check WiFi permissions.</td></tr>"
            html = ("<h1>WiFi audit - own network</h1>"
                    f"<p>{data['networks_seen']} networks seen. Congestion: {data['channel_congestion']}</p>"
                    f"<table border=1 cellpadding=6><tr><th>SSID</th><th>Signal</th><th>Channel</th><th>Security</th></tr>{rows}</table>"
                    "<h2>Encryption flags</h2><ul>" + "".join(f"<li>{f}</li>" for f in data["encryption_flags"]) + "</ul>"
                    "<h2>Router hardening</h2><ul>" + "".join(f"<li>{h}</li>" for h in HARDENING) + "</ul>"
                    f"<p>Own LAN (ARP): {', '.join(data['own_lan_devices_from_arp']) or 'none cached'}</p>")
            self.send_response(200); self.send_header("Content-Type","text/html"); self.end_headers()
            self.wfile.write(html.encode())
        def log_message(self, *a): pass
    print("WiFi audit UI: http://127.0.0.1:8765")
    HTTPServer(("127.0.0.1", 8765), Handler).serve_forever()


if __name__ == "__main__":
    ap = argparse.ArgumentParser(); ap.add_argument("--serve", action="store_true")
    ap.add_argument("--export"); ap.add_argument("--password")
    a = ap.parse_args()
    if a.password: print("password:", password_strength(a.password))
    if a.serve: serve()
    else:
        data = report(); print(json.dumps(data, indent=2))
        if a.export: open(a.export, "w").write(json.dumps(data, indent=2)); print("exported", a.export)
