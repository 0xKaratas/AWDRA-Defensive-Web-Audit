# AWDRA — Defensive Web Audit

AWDRA is a passive, low-impact HTTP configuration checker. This public-preparation version replaces the earlier autonomous exploitation prototype.

## What it checks

- Common HTTP security headers
- Basic HSTS configuration presence
- Exposed server banner
- Basic cookie flags
- Public availability of `robots.txt`

It makes only GET requests to the explicitly supplied origin root and `/robots.txt`, verifies TLS certificates, and blocks cross-origin redirects. It does not brute-force, exploit, upload files, execute commands, access credentials, or establish persistence.

## Usage

```bash
python3 awdra.py https://your-owned-domain.example --i-am-authorized
python3 awdra.py https://your-owned-domain.example --i-am-authorized --json
```

Use only on systems you own or have written permission to assess. Keep request volume low and coordinate with the system owner.

## Tests

```bash
python3 -m unittest discover -s tests -v
```
