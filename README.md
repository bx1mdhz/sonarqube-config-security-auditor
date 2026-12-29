# SonarQube Config Security Auditor

Offline SonarQube config auditor: force-auth and permissions, SSO, tokens, database, plugins, quality gates, backups and exposure.

By **KADIM Mohamed**. Defensive/offline only: it analyses text you provide
from your own systems, never connects to any server, needs no credentials,
redacts secret-looking values, and never stores the raw input.

![KADIM Mohamed](static/signature.svg)

## Run the web UI (port 3131)

```bash
pip install -r requirements.txt
python app.py          # http://127.0.0.1:3131
```

## CLI

```bash
python cli.py --demo good
python cli.py --demo bad
python cli.py --demo mixed
python cli.py --file my-config.txt --out report.md
python cli.py --text "sonarqube_publicly_exposed = true" --no-save
python cli.py --list
```

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest -q
```

## Checks (40)

- [high] SonarQube web UI is publicly exposed without SSO (network)
- [critical] Force authentication is disabled (auth)
- [high] Anonymous users can browse projects (auth)
- [critical] Default admin/admin password was not changed (auth)
- [medium] SSO (SAML/OIDC) is not enabled (auth)
- [medium] Shared local user accounts are used (auth)
- [critical] The 'Anyone' group has admin permissions (auth)
- [medium] Any logged-in user can create projects (auth)
- [high] New projects are not private by default (auth)
- [high] Too many global administrators (auth)
- [high] HTTPS is disabled / plain HTTP is used (tls)
- [high] Old TLS minimum version allowed (tls)
- [medium] SonarQube binds 0.0.0.0 without a proxy (network)
- [medium] No firewall allowlist in front of SonarQube (network)
- [critical] SonarQube database port is publicly exposed (database)
- [high] Database password is weak/default (database)
- [medium] Database connection does not use SSL (database)
- [high] Embedded H2 database is used in production (database)
- [high] One scanner token is shared by all CI jobs (tokens)
- [medium] User tokens live over 365 days (tokens)
- [critical] Sonar tokens are committed in code/CI files (tokens)
- [high] Audit logging is off (Enterprise) (logging)
- [low] Logs are plain text, not JSON (logging)
- [medium] Log rotation is not configured (logging)
- [high] SonarQube runs as root (operations)
- [high] Data directory is world-writable (777) (operations)
- [high] sonar.properties is world-readable/writable (777) (operations)
- [medium] SonarQube version is over 180 days old (operations)
- [high] Unvetted third-party plugins are installed (plugins)
- [low] Plugins are over 365 days without update (plugins)
- [medium] Webhooks have no secret/signature check (integrations)
- [high] GitHub/GitLab ALM token has broad admin scope (integrations)
- [medium] Quality gate is not enforced in CI (quality)
- [medium] Security hotspots are not reviewed (quality)
- [medium] No database backup schedule (backup)
- [high] Backups are not encrypted (backup)
- [low] Detailed internal errors are shown to users (operations)
- [medium] No rate-limit policy on the web UI/API (network)
- [medium] Reverse proxy sends no security headers (network)
- [critical] Embedded Elasticsearch port is publicly exposed (network)

## License

MIT — see [LICENSE](LICENSE).
