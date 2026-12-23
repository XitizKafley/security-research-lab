# Security Research Lab

**One repo. One launcher. Every audit tool I run against my own systems.**

I engineered this toolkit to audit my own stack the way an attacker reads it: exposed headers, open local ports, weak passwords, phishing-shaped URLs, noisy logs, forgotten subdomains, and my own WiFi. Defensive only, scope enforced in code.

**Legal scope.** Localhost/private targets by default. Public hosts require `--i-own-this` — your explicit statement of ownership or written permission. No deauth, no handshake capture, no password cracking, no unauthorized access. Ever.

## Install / run

No dependencies. Python 3.10+, stdlib only.

```bash
git clone https://github.com/XitizKafley/security-research-lab.git
cd security-research-lab
python3 tools.py --help
```

## Tools

```bash
# Security headers on your own site
python3 tools.py headers http://localhost:8000
python3 tools.py headers https://your-own-domain.example --i-own-this

# Subdomain check - your domain only
python3 tools.py subdomains your-domain.example --i-own-this

# Port scan - localhost / private LAN only, enforced
python3 tools.py ports 127.0.0.1 22,80,443,8000

# Password auditor - local, nothing leaves the machine
python3 tools.py password 'correct horse battery staple'

# Log analyzer - top IPs, statuses, paths, error share
python3 tools.py logs access.log

# Phishing URL checker - offline heuristics
python3 tools.py url 'http://paypa1-secure-login.example/verify'

# WiFi own-network audit: SSIDs, signal, channel congestion,
# encryption flags, own-LAN inventory, router hardening, export
python3 wifi_audit.py
python3 wifi_audit.py --export report.json
python3 wifi_audit.py --serve        # web UI at http://127.0.0.1:8765
```

## Architecture

```
tools.py        one CLI launcher (argparse subcommands)
scanner.py      header checklist + scope guard + password scoring
wifi_audit.py   OS WiFi scan (nmcli/netsh), congestion, encryption,
                ARP own-LAN inventory, hardening checklist, web UI
test_tools.py   pytest suite: scope guard, password, URL, WiFi analysis
```

## Tests

```bash
python3 -m pytest -q
```

## Roadmap

- TLS expiry/protocol and cookie-flag audit for owned domains
- AI prompt-injection test cases against my own assistants
- HTML report export for the WiFi audit

Built by Kshitij Sharma, Gangtok · [HackerOne](https://hackerone.com/mechmacho) · [LinkedIn](https://www.linkedin.com/in/kshitij-s-7025041a6) · [GitHub](https://github.com/XitizKafley)
