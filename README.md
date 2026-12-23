# Security Research Lab

I built this to audit my own systems the way an attacker would read them: security headers, disclosure, and password hygiene. One GET request, a hard checklist, zero noise.

**Legal scope — enforced in code.** The scanner talks to localhost/private addresses by default and refuses public hosts unless you pass `--i-own-this`, your explicit statement of ownership or written permission. No payloads. No brute force. No third-party targets. Ever.

## Run it

```bash
python3 scanner.py http://localhost:8000
python3 scanner.py https://your-own-domain.example --i-own-this
```

Checks: HSTS, CSP, X-Content-Type-Options, frame protection, Referrer-Policy, and Server-header disclosure. `password_strength()` in the same file scores your own passwords locally — nothing leaves the machine.

## Next

- TLS certificate expiry + protocol check for owned domains
- Cookie flag audit (Secure / HttpOnly / SameSite)
- AI prompt-injection test cases against my own assistants

Built by Kshitij Sharma · [HackerOne](https://hackerone.com/mechmacho) · [GitHub](https://github.com/XitizKafley)
