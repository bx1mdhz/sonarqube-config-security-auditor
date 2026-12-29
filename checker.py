"""SonarQube Config Security Auditor — offline auditor.

Analyses only the text you provide, locally, with the Python standard
library. It never connects to any server, never runs the audited software
and needs no credentials. Secret-looking values are redacted from every
finding and the raw input is never stored — only a summary + findings.
"""
import re

SEVERITY_POINTS = {"critical": 20, "high": 12, "medium": 6, "low": 2, "info": 0}
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

# Each rule: id, title, severity, category, kind, key, values, good, fix.
# kind: eq / contains / missing / lt / gt (see _triggered).
RULES = [{'id': 'web-ui-public', 'title': 'SonarQube web UI is publicly exposed without SSO', 'severity': 'high', 'category': 'network', 'kind': 'eq', 'key': 'sonarqube_publicly_exposed', 'values': ['true'], 'good': 'false', 'fix': 'Keep SonarQube private or behind SSO/VPN.'}, {'id': 'force-auth-off', 'title': 'Force authentication is disabled', 'severity': 'critical', 'category': 'auth', 'kind': 'eq', 'key': 'force_authentication_enabled', 'values': ['false'], 'good': 'true', 'fix': 'Enable sonar.forceAuthentication so code/issues are not public.'}, {'id': 'anonymous-browse', 'title': 'Anonymous users can browse projects', 'severity': 'high', 'category': 'auth', 'kind': 'eq', 'key': 'anonymous_browse_allowed', 'values': ['true'], 'good': 'false', 'fix': 'Remove anonymous browse permission.'}, {'id': 'default-admin-password', 'title': 'Default admin/admin password was not changed', 'severity': 'critical', 'category': 'auth', 'kind': 'eq', 'key': 'default_admin_password_in_use', 'values': ['true'], 'good': 'false', 'fix': 'Change the default admin password immediately.'}, {'id': 'sso-off', 'title': 'SSO (SAML/OIDC) is not enabled', 'severity': 'medium', 'category': 'auth', 'kind': 'eq', 'key': 'sso_enabled', 'values': ['false'], 'good': 'true', 'fix': 'Use SAML/OIDC SSO with MFA from your identity provider.'}, {'id': 'local-users-shared', 'title': 'Shared local user accounts are used', 'severity': 'medium', 'category': 'auth', 'kind': 'eq', 'key': 'shared_local_accounts_used', 'values': ['true'], 'good': 'false', 'fix': 'One account per person; no shared logins.'}, {'id': 'everyone-admin', 'title': "The 'Anyone' group has admin permissions", 'severity': 'critical', 'category': 'auth', 'kind': 'eq', 'key': 'anyone_group_admin', 'values': ['true'], 'good': 'false', 'fix': 'Remove admin rights from Anyone/sonar-users groups.'}, {'id': 'project-creation-open', 'title': 'Any logged-in user can create projects', 'severity': 'medium', 'category': 'auth', 'kind': 'eq', 'key': 'any_user_can_create_projects', 'values': ['true'], 'good': 'false', 'fix': 'Limit project creation to admins/CI service accounts.'}, {'id': 'private-projects-default-off', 'title': 'New projects are not private by default', 'severity': 'high', 'category': 'auth', 'kind': 'eq', 'key': 'new_projects_private_by_default', 'values': ['false'], 'good': 'true', 'fix': 'Make new projects private by default.'}, {'id': 'global-admin-many', 'title': 'Too many global administrators', 'severity': 'high', 'category': 'auth', 'kind': 'eq', 'key': 'excessive_global_admins', 'values': ['true'], 'good': 'false', 'fix': 'Keep global admins to a small named group.'}, {'id': 'https-off', 'title': 'HTTPS is disabled / plain HTTP is used', 'severity': 'high', 'category': 'tls', 'kind': 'eq', 'key': 'https_enabled', 'values': ['false'], 'good': 'true', 'fix': 'Serve SonarQube over HTTPS only.'}, {'id': 'tls-min-old', 'title': 'Old TLS minimum version allowed', 'severity': 'high', 'category': 'tls', 'kind': 'contains', 'key': 'tls_min_version', 'values': ['tls1.0', 'tls1.1', 'sslv3'], 'good': 'tls1.2', 'fix': 'Require TLS 1.2 or newer at the proxy.'}, {'id': 'bind-all', 'title': 'SonarQube binds 0.0.0.0 without a proxy', 'severity': 'medium', 'category': 'network', 'kind': 'contains', 'key': 'sonarqube_bind_address', 'values': ['0.0.0.0'], 'good': '127.0.0.1', 'fix': 'Bind locally and expose only via your reverse proxy.'}, {'id': 'firewall-allowlist-missing', 'title': 'No firewall allowlist in front of SonarQube', 'severity': 'medium', 'category': 'network', 'kind': 'missing', 'key': 'firewall_allowlist', 'values': [], 'good': '10.0.0.0/8', 'fix': 'Allow only developers/CI to reach SonarQube.'}, {'id': 'db-port-public', 'title': 'SonarQube database port is publicly exposed', 'severity': 'critical', 'category': 'database', 'kind': 'eq', 'key': 'database_port_publicly_exposed', 'values': ['true'], 'good': 'false', 'fix': 'Keep PostgreSQL private; only SonarQube should reach it.'}, {'id': 'db-password-weak', 'title': 'Database password is weak/default', 'severity': 'high', 'category': 'database', 'kind': 'eq', 'key': 'database_password_strength', 'values': ['weak', 'default', 'plain'], 'good': 'strong-unique', 'fix': 'Use a long unique database password from a secrets manager.'}, {'id': 'db-ssl-off', 'title': 'Database connection does not use SSL', 'severity': 'medium', 'category': 'database', 'kind': 'eq', 'key': 'database_ssl_enabled', 'values': ['false'], 'good': 'true', 'fix': 'Enable SSL between SonarQube and its database.'}, {'id': 'embedded-db-prod', 'title': 'Embedded H2 database is used in production', 'severity': 'high', 'category': 'database', 'kind': 'eq', 'key': 'embedded_database_in_production', 'values': ['true'], 'good': 'false', 'fix': 'Use PostgreSQL in production; H2 is for evaluation only.'}, {'id': 'scanner-token-shared', 'title': 'One scanner token is shared by all CI jobs', 'severity': 'high', 'category': 'tokens', 'kind': 'eq', 'key': 'shared_scanner_token_used', 'values': ['true'], 'good': 'false', 'fix': 'Use one revocable token per project/CI job.'}, {'id': 'token-age-long', 'title': 'User tokens live over 365 days', 'severity': 'medium', 'category': 'tokens', 'kind': 'gt', 'key': 'max_token_age_days', 'values': ['365'], 'good': '90', 'fix': 'Expire tokens and rotate them regularly.'}, {'id': 'tokens-in-code', 'title': 'Sonar tokens are committed in code/CI files', 'severity': 'critical', 'category': 'tokens', 'kind': 'eq', 'key': 'tokens_committed_in_code', 'values': ['true'], 'good': 'false', 'fix': 'Move tokens to CI secrets; revoke exposed ones.'}, {'id': 'audit-log-off', 'title': 'Audit logging is off (Enterprise)', 'severity': 'high', 'category': 'logging', 'kind': 'eq', 'key': 'audit_logging_enabled', 'values': ['false'], 'good': 'true', 'fix': 'Enable audit logs for admin/permission changes.'}, {'id': 'log-format-plain', 'title': 'Logs are plain text, not JSON', 'severity': 'low', 'category': 'logging', 'kind': 'eq', 'key': 'log_format', 'values': ['plain', 'text'], 'good': 'json', 'fix': 'Use structured logs your SIEM can parse.'}, {'id': 'log-rotation-off', 'title': 'Log rotation is not configured', 'severity': 'medium', 'category': 'logging', 'kind': 'eq', 'key': 'log_rotation_enabled', 'values': ['false'], 'good': 'true', 'fix': 'Rotate/compress logs so disks do not fill.'}, {'id': 'run-as-root', 'title': 'SonarQube runs as root', 'severity': 'high', 'category': 'operations', 'kind': 'eq', 'key': 'run_as_root', 'values': ['true'], 'good': 'false', 'fix': 'Run SonarQube as a dedicated unprivileged user.'}, {'id': 'data-dir-perms', 'title': 'Data directory is world-writable (777)', 'severity': 'high', 'category': 'operations', 'kind': 'contains', 'key': 'data_directory_permissions', 'values': ['777'], 'good': '0750', 'fix': 'Set data/conf dirs to 0750/0640.'}, {'id': 'config-perms', 'title': 'sonar.properties is world-readable/writable (777)', 'severity': 'high', 'category': 'operations', 'kind': 'contains', 'key': 'config_file_permissions', 'values': ['777'], 'good': '0640', 'fix': 'Set sonar.properties to 0640; it holds DB credentials.'}, {'id': 'version-stale', 'title': 'SonarQube version is over 180 days old', 'severity': 'medium', 'category': 'operations', 'kind': 'gt', 'key': 'sonarqube_version_age_days', 'values': ['180'], 'good': '30', 'fix': 'Update SonarQube; old versions carry known CVEs.'}, {'id': 'plugins-unvetted', 'title': 'Unvetted third-party plugins are installed', 'severity': 'high', 'category': 'plugins', 'kind': 'eq', 'key': 'unvetted_plugins_installed', 'values': ['true'], 'good': 'false', 'fix': 'Only install plugins from trusted sources and review them.'}, {'id': 'plugin-age', 'title': 'Plugins are over 365 days without update', 'severity': 'low', 'category': 'plugins', 'kind': 'gt', 'key': 'plugin_age_days', 'values': ['365'], 'good': '90', 'fix': 'Update/remove stale plugins.'}, {'id': 'webhooks-no-secret', 'title': 'Webhooks have no secret/signature check', 'severity': 'medium', 'category': 'integrations', 'kind': 'eq', 'key': 'webhooks_without_secret', 'values': ['true'], 'good': 'false', 'fix': 'Set webhook secrets and verify signatures.'}, {'id': 'alm-token-broad', 'title': 'GitHub/GitLab ALM token has broad admin scope', 'severity': 'high', 'category': 'integrations', 'kind': 'eq', 'key': 'alm_token_broad_scope', 'values': ['true'], 'good': 'false', 'fix': 'Give the ALM app/token the minimum scopes.'}, {'id': 'quality-gate-off', 'title': 'Quality gate is not enforced in CI', 'severity': 'medium', 'category': 'quality', 'kind': 'eq', 'key': 'quality_gate_enforced_in_ci', 'values': ['false'], 'good': 'true', 'fix': 'Fail CI when the quality gate fails.'}, {'id': 'security-hotspots-unreviewed', 'title': 'Security hotspots are not reviewed', 'severity': 'medium', 'category': 'quality', 'kind': 'eq', 'key': 'security_hotspots_reviewed', 'values': ['false'], 'good': 'true', 'fix': 'Review every security hotspot before release.'}, {'id': 'backup-schedule-missing', 'title': 'No database backup schedule', 'severity': 'medium', 'category': 'backup', 'kind': 'missing', 'key': 'backup_schedule', 'values': [], 'good': 'daily', 'fix': 'Schedule DB backups and test restores.'}, {'id': 'backup-encryption-off', 'title': 'Backups are not encrypted', 'severity': 'high', 'category': 'backup', 'kind': 'eq', 'key': 'backup_encryption_enabled', 'values': ['false'], 'good': 'true', 'fix': 'Encrypt backups; they contain your source analysis.'}, {'id': 'detailed-errors', 'title': 'Detailed internal errors are shown to users', 'severity': 'low', 'category': 'operations', 'kind': 'eq', 'key': 'detailed_errors_exposed', 'values': ['true'], 'good': 'false', 'fix': 'Show generic errors publicly; keep traces in logs.'}, {'id': 'rate-limit-missing', 'title': 'No rate-limit policy on the web UI/API', 'severity': 'medium', 'category': 'network', 'kind': 'missing', 'key': 'rate_limit_policy', 'values': [], 'good': '100r/m', 'fix': 'Rate-limit login/API endpoints at the proxy.'}, {'id': 'security-headers-missing', 'title': 'Reverse proxy sends no security headers', 'severity': 'medium', 'category': 'network', 'kind': 'missing', 'key': 'reverse_proxy_security_headers', 'values': [], 'good': 'hsts-nosniff', 'fix': 'Add HSTS and X-Content-Type-Options at the proxy.'}, {'id': 'elasticsearch-public', 'title': 'Embedded Elasticsearch port is publicly exposed', 'severity': 'critical', 'category': 'network', 'kind': 'eq', 'key': 'elasticsearch_port_publicly_exposed', 'values': ['true'], 'good': 'false', 'fix': "Never expose SonarQube's search port (9001) publicly."}]

def canon(k):
    return k.strip().strip('"').strip("'").lower().replace("-", "_")


def redact(text):
    """Redact secret-looking values from evidence text."""
    if not text:
        return ""
    out = str(text)
    out = re.sub(
        r"(?i)\b([\w-]*(?:password|passwd|private_?key|preshared_?key|secret|"
        r"cookie|token|api_?key|credential|basic_auth)[\w-]*)\s*[=:]\s*\S+",
        r"\1=[REDACTED]", out)
    out = re.sub(r"[A-Za-z0-9+/]{40,}={0,2}", "[REDACTED]", out)
    return " ".join(out.split())[:220]


def parse(text):
    """Parse 'key = value' / 'key: value' / 'key value' lines into a dict."""
    data = {}
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if line.startswith("[") and line.endswith("]"):
            continue
        line = line.split(" #", 1)[0].split(" ;", 1)[0].strip()
        if "=" in line:
            k, v = line.split("=", 1)
        elif ":" in line and "://" not in line:
            k, v = line.split(":", 1)
        else:
            parts = line.split(None, 1)
            k = parts[0]
            v = parts[1] if len(parts) > 1 else ""
        k = canon(k)
        v = v.strip().strip(",").strip('"').strip("'")
        if k:
            data.setdefault(k, []).append(v)
    return data


def _num(v):
    m = re.search(r"-?\d+(\.\d+)?", str(v).replace(",", ""))
    return float(m.group()) if m else None


def _triggered(rule, data):
    vals = data.get(canon(rule["key"]), [])
    kind = rule["kind"]
    targets = [str(t).lower() for t in rule["values"]]
    if kind == "missing":
        return not vals
    if kind == "missing_or_empty":
        return (not vals) or all(not v.strip() for v in vals)
    if kind == "present":
        return bool(vals)
    if kind == "duplicate":
        return len(vals) > 1
    if not vals:
        return False
    low = [v.lower().strip().strip('"').strip("'") for v in vals]
    if kind == "eq":
        return any(v in targets for v in low)
    if kind == "contains":
        return any(t in v for v in low for t in targets)
    if kind == "notin_contains":
        return not any(t in v for v in low for t in targets)
    if kind in ("lt", "gt"):
        lim = float(targets[0])
        for v in vals:
            n = _num(v)
            if n is None:
                continue
            if kind == "lt" and n < lim:
                return True
            if kind == "gt" and n > lim:
                return True
        return False
    return False


def audit_text(text, name="Audit"):
    """Audit config/posture text and return score, grade and findings."""
    text = text or ""
    data = parse(text)
    findings = []
    for rule in RULES:
        if _triggered(rule, data):
            vals = data.get(canon(rule["key"]), [])
            ev = f"{rule['key']}={vals[0]}" if vals else f"{rule['key']} is missing"
            findings.append({"id": rule["id"], "title": rule["title"],
                             "severity": rule["severity"], "category": rule["category"],
                             "fix": rule["fix"], "evidence": redact(ev)})
    if not text.strip():
        findings.append({"id": "empty-input", "title": "Empty input", "severity": "info",
                         "category": "input",
                         "fix": "Paste a config / answers to audit.", "evidence": ""})
    findings.sort(key=lambda f: (SEVERITY_ORDER[f["severity"]], f["id"]))
    score = max(0, 100 - sum(SEVERITY_POINTS[f["severity"]] for f in findings))
    grade = "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 60 else "D" if score >= 40 else "F"
    cats = {}
    for rule in RULES:
        cats.setdefault(rule["category"], {"total": 0, "failed": 0})
    for rule in RULES:
        cats[rule["category"]]["total"] += 1
    for f in findings:
        if f["category"] in cats:
            cats[f["category"]]["failed"] += 1
    for c in cats.values():
        c["score"] = round(100 * (c["total"] - c["failed"]) / c["total"]) if c["total"] else 100
    return {"name": name or "Audit", "score": score, "grade": grade,
            "findings": findings, "categories": cats,
            "summary": {"keys_found": len(data), "rules_checked": len(RULES),
                        "findings": len(findings)}}
