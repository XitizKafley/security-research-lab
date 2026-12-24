# Security Research Lab

[![CI](https://github.com/XitizKafley/security-research-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/XitizKafley/security-research-lab/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.10%2B-blue)](https://www.python.org/)
[![Live demo](https://img.shields.io/badge/live%20demo-GitHub%20Pages-2ea44f)](https://xitizkafley.github.io/security-research-lab/)

**One repo. One launcher. Every audit tool I run against my own systems — now with an interactive UI.**

## Start in 3 steps

1. **Try it now (no install):** open the [live demo](https://xitizkafley.github.io/security-research-lab/) — password, phishing-URL and log tools run in your browser; the other tabs show clearly labelled samples.
2. **Run the full UI locally (one command):**

   ```bash
   git clone https://github.com/XitizKafley/security-research-lab.git
   cd security-research-lab
   python3 app.py
   ```

   Your browser opens `http://127.0.0.1:8765`. No dependencies — Python 3.10+ stdlib only.
3. **Windows:** download/clone the repo and **double-click `run.bat`**.

## Interactive UI

Tabs, forms, presets and graded result cards (copy/download JSON) for:

| Tab | What it does | Scope |
|---|---|---|
| WiFi audit | Visible networks, security/risk, signal filter, hardening tips, own-LAN inventory | Your machine / own network |
| Security headers | Grades 7 headers (A–F) with missing-header fixes | Localhost, or public only with ownership confirmation |
| Ports | Presets + custom lists/ranges, open/closed table | Localhost/private only, enforced |
| Password auditor | Live strength meter, passphrase generator | Local only, never stored |
| Log analyzer | Paste or load a log file; top IPs/paths, 4xx/5xx share | Your logs |
| Phishing URL | Offline heuristics with sample buttons | Any URL string (no fetching) |
| Subdomains | Common/extended wordlist DNS resolution | Your domain only, confirmation required |

**Legal scope.** Defensive only: no deauthentication, no handshake capture, no password cracking, no unauthorized access. Ever. Public targets require your explicit statement of ownership or written permission, enforced in the UI and CLI (`--i-own-this`).

## CLI (still works)

```bash
python3 tools.py headers http://localhost:8000
python3 tools.py headers https://your-own-domain.example --i-own-this
python3 tools.py subdomains your-domain.example --i-own-this
python3 tools.py ports 127.0.0.1 22,80,443,8000
python3 tools.py password 'correct horse battery staple'
python3 tools.py logs access.log
python3 tools.py url 'http://paypa1-secure-login.example/verify'
python3 wifi_audit.py            # own-network WiFi audit
python3 wifi_audit.py --export report.json
```

## How it is built

```
app.py          one-command local UI server (127.0.0.1 only, JSON APIs)
docs/index.html interactive UI — same file serves the GitHub Pages demo
run.bat         Windows double-click launcher
tools.py        CLI launcher (headers/subdomains/ports/password/logs/url)
scanner.py      header checklist + scope guard + password scoring
wifi_audit.py   OS WiFi scan (nmcli/netsh), congestion, encryption, LAN inventory
test_tools.py   CLI/scope tests
test_app.py     UI backend + scope-guardrail tests
```

## Tests

```bash
python3 -m unittest discover -v
```

CI runs the test suite on every push (see the badge above).
