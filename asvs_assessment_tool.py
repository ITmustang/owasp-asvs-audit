#!/usr/bin/env python3
"""OWASP ASVS 5.0 first-pass triage tool (CSV-driven).

This is a KEYWORD-based triage aid, not a real static analyser. It greps the
source tree for patterns associated with each ASVS requirement area and reports
whether *evidence of a relevant control* was found. It does NOT prove the
control is correct. Every "Evidence Found" is really "evidence found — verify
manually", and every "No Evidence" may be a true gap or simply not applicable.
Treat the output as a checklist and a place to start, not an audit result.

Outputs an HTML report and (by default) a machine-readable JSON file.

Usage:
    python asvs_assessment_tool.py <source_dir> [--output report.html]
        [--json report.json] [--csv path/to/asvs.csv] [--project "Name"]
"""

import argparse
import csv
import datetime
import html
import json
import os
import re
from collections import OrderedDict
from pathlib import Path

CSV_FILE = "OWASP_Application_Security_Verification_Standard_5.0.0_en.csv"

# ---------------------------------------------------------------------------
# File types. Broadened well past the original js/ts/py/php/java/cs so that
# Kotlin, smali (decompiled Android), Go, Ruby, Swift, Rust and common config
# files are covered.
# ---------------------------------------------------------------------------
CODE_EXTS = {
    ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs",
    ".py", ".rb", ".php", ".java", ".kt", ".kts", ".smali",
    ".cs", ".go", ".swift", ".scala", ".rs", ".c", ".cc", ".cpp", ".m", ".mm",
}
CONFIG_EXTS = {
    ".json", ".yml", ".yaml", ".xml", ".toml", ".ini", ".conf", ".cfg",
    ".properties", ".gradle", ".env", ".plist",
}
ALL_EXTS = CODE_EXTS | CONFIG_EXTS

SKIP_DIRS = {".git", "node_modules", "vendor", "dist", "build", "__pycache__",
             ".gradle", ".idea", "venv", ".venv", "target"}

MAX_EVIDENCE_FILES = 8        # cap evidence shown per requirement
MAX_BYTES = 2_000_000        # skip files bigger than this

# Status vocabulary (deliberately not "Pass"/"Fail" — see module docstring).
ST_EVIDENCE = "Evidence Found (verify)"   # relevant control pattern present
ST_RISK = "Risk Indicator"            # dangerous pattern present
ST_NONE = "No Evidence"               # nothing relevant matched
ST_MANUAL = "Manual Review"           # no automated rule for this requirement


# ---------------------------------------------------------------------------
# Rules table. Each rule maps an ASVS requirement (matched by keywords in its
# description) to evidence patterns. `good` = evidence a control exists;
# `bad` = a risk indicator. `scope` selects which files to search. `confidence`
# reflects how reliably the keywords indicate the control is really present.
# Rules are tried in order; first keyword match wins.
# ---------------------------------------------------------------------------
RULES = [
    {
        "id": "injection",
        "keywords": ["encode", "escape", "sanitize", "injection", "parameterized",
                     "orm", "sql", "ldap", "xpath", "os command", "deserializ",
                     "xxe", "eval", "template injection"],
        "good": r"\b(encodeuri|escapehtml|sanitize|sanitize-html|dompurify|"
                r"parameterized|preparedstatement|sqlalchemy|sequelize|mongoose|"
                r"htmlspecialchars|htmlentities|filter_var|express-validator)\b",
        "bad": r"(\beval\s*\(|\bexec\s*\(|child_process|os\.system|subprocess\.|"
               r"rawquery|dangerouslysetinnerhtml|ProcessBuilder|Runtime\.exec|"
               r"\.innerHTML\s*=)",
        "scope": "code", "confidence": "Medium",
        "advice": "Confirm output encoding and parameterized queries on every "
                  "sink; replace eval/exec/raw queries and raw HTML injection.",
    },
    {
        "id": "validation",
        "keywords": ["input validation", "business logic", "validate", "schema validation"],
        "good": r"\b(joi|yup|zod|ajv|express-validator|class-validator|pydantic|"
                r"marshmallow|cerberus|validateschema|checkschema|validator)\b",
        "bad": None, "scope": "code", "confidence": "Low",
        "advice": "Validation keywords are weak signals; confirm validation is "
                  "enforced server-side on the right fields and flows.",
    },
    {
        "id": "frontend_headers",
        "keywords": ["cookie", "csp", "content-security-policy", "hsts", "cors",
                     "x-content-type-options", "referrer policy", "frame-ancestors",
                     "subresource integrity", "set-cookie", "samesite"],
        "good": r"(content-security-policy|helmet|strict-transport-security|hsts|"
                r"samesite|httponly|secure\s*[:=]|x-content-type-options|"
                r"referrer-policy|frame-ancestors|integrity=)",
        "bad": None, "scope": "all", "confidence": "Medium",
        "advice": "Verify headers are actually sent (not just referenced) and "
                  "cookies set Secure+HttpOnly+SameSite.",
    },
    {
        "id": "api",
        "keywords": ["content-type", "cors", "http method", "websocket", "graphql",
                     "rest", "openapi", "swagger", "endpoint"],
        "good": r"(access-control-allow-origin|cors\(|graphql|openapi|swagger|"
                r"express\.router|fastapi|@restcontroller|@requestmapping)",
        "bad": r"access-control-allow-origin['\"\s:=]+\*",
        "scope": "all", "confidence": "Low",
        "advice": "Check CORS is not a wildcard, methods are restricted, and the "
                  "schema is not over-exposed.",
    },
    {
        "id": "files",
        "keywords": ["file upload", "file download", "file storage", "file type",
                     "magic bytes", "antivirus", "symlink", "archive", "compressed"],
        "good": r"(multer|busboy|formidable|mimetype|magic\s*bytes|clamav|"
                r"antivirus|file-type|sanitize.*filename)",
        "bad": None, "scope": "code", "confidence": "Low",
        "advice": "Confirm upload type/size validation, AV scanning and safe "
                  "storage paths; watch for path traversal and zip-slip.",
    },
    {
        "id": "authn",
        "keywords": ["password", "authentication", "mfa", "multi-factor", "login",
                     "logout", "account lockout", "credential", "otp"],
        "good": r"\b(bcrypt|argon2|scrypt|pbkdf2|passport|oauth|otplib|speakeasy|"
                r"lockout|rate.?limit|webauthn)\b",
        "bad": r"(md5|sha1)\s*\(.*passw|password\s*==|password\s*===",
        "scope": "code", "confidence": "Medium",
        "advice": "Confirm strong password hashing (argon2/bcrypt), lockout/rate "
                  "limiting, and MFA where required.",
    },
    {
        "id": "session",
        "keywords": ["session", "timeout", "invalidation", "reauthentication"],
        "good": r"(express-session|session\.|cookie-session|invalidate|"
                r"session.*timeout|regenerate)",
        "bad": None, "scope": "code", "confidence": "Low",
        "advice": "Verify session IDs rotate on login, expire, and are "
                  "invalidated on logout.",
    },
    {
        "id": "authz",
        "keywords": ["authorization", "access control", "permission", "role",
                     "rbac", "abac", "object reference", "idor", "multi-tenant"],
        "good": r"\b(authorize|rbac|abac|casl|can\(|hasrole|haspermission|"
                r"@preauthorize|ensureauthorized|accesscontrol)\b",
        "bad": None, "scope": "code", "confidence": "Low",
        "advice": "Access control must be verified manually per object/endpoint; "
                  "keyword presence says little about IDOR/BOLA coverage.",
    },
    {
        "id": "jwt",
        "keywords": ["jwt", "mac", "claims", "audience", "issuer", "signature",
                     "jws", "jwk"],
        "good": r"\b(jsonwebtoken|jwt\.verify|jose|jws|jwk|verify.*signature|"
                r"audience|issuer)\b",
        "bad": r"(algorithm['\"\s:=]+none|jwt\.decode\([^,]*verify\s*=\s*false)",
        "scope": "code", "confidence": "Medium",
        "advice": "Confirm signatures are verified, alg is pinned (never 'none'), "
                  "and aud/iss/exp are checked.",
    },
    {
        "id": "oauth",
        "keywords": ["oauth", "oidc", "openid", "authorization server",
                     "access token", "refresh token", "client secret", "pkce", "scope"],
        "good": r"\b(oauth|oidc|openid|pkce|code_verifier|code_challenge|"
                r"client_secret|refresh_token)\b",
        "bad": None, "scope": "code", "confidence": "Low",
        "advice": "Verify PKCE for public clients, exact redirect-URI matching "
                  "and least-privilege scopes.",
    },
    {
        "id": "crypto",
        "keywords": ["crypto", "encryption", "hash", "key management", "random",
                     "nonce", "ecc", "rsa", "aes", "pbkdf2", "argon2", "bcrypt"],
        "good": r"\b(crypto\.|libsodium|bouncycastle|aes-256|argon2|bcrypt|"
                r"pbkdf2|secretbox|getrandomvalues|securerandom)\b",
        "bad": r"\b(md5|sha1|des|rc4|ecb|math\.random|new\s+random\()\b",
        "scope": "code", "confidence": "Medium",
        "advice": "Confirm modern algorithms, authenticated encryption, CSPRNGs, "
                  "and proper key management; flag MD5/SHA1/DES/ECB/Math.random.",
    },
    {
        "id": "tls",
        "keywords": ["tls", "https", "ssl", "certificate", "mtls", "ocsp", "ech"],
        "good": r"\b(tlsv1\.[23]|https|sslcontext|certificatepinner|mtls|"
                r"requirehttps|hsts)\b",
        "bad": r"(verify\s*=\s*false|rejectunauthorized\s*:\s*false|"
               r"trustallcerts|allowallhostname|insecureskipverify\s*:\s*true)",
        "scope": "all", "confidence": "Medium",
        "advice": "Confirm TLS1.2+ enforced and certificate validation is not "
                  "disabled anywhere.",
    },
    {
        "id": "config",
        "keywords": ["config", "secret", "debug", "allowlist", "resource limit",
                     "directory listing", "trace method", "version info"],
        "good": r"\b(dotenv|vault|secretmanager|process\.env|config\.|allowlist|"
                r"ratelimit)\b",
        "bad": r"(debug\s*[:=]\s*true|api[_-]?key\s*[:=]\s*['\"][A-Za-z0-9]{12,}|"
               r"secret\s*[:=]\s*['\"][^'\"]{8,}|password\s*[:=]\s*['\"][^'\"]{4,})",
        "scope": "all", "confidence": "Medium",
        "advice": "Confirm no hardcoded secrets, debug disabled in prod, and "
                  "resource limits configured.",
    },
    {
        "id": "data_protection",
        "keywords": ["sensitive data", "data protection", "masking", "retention",
                     "privacy", "minimization", "client storage"],
        "good": r"\b(mask|redact|clear-site-data|data.*retention|anonymize|"
                r"localstorage|sessionstorage|indexeddb)\b",
        "bad": None, "scope": "code", "confidence": "Low",
        "advice": "Verify sensitive data is masked at rest/in logs, retention is "
                  "bounded, and client storage holds no secrets.",
    },
    {
        "id": "dependencies",
        "keywords": ["sbom", "dependency", "third-party", "library", "component",
                     "mass assignment", "race condition", "deadlock"],
        "good": r"(package-lock\.json|yarn\.lock|requirements\.txt|pom\.xml|"
                r"go\.mod|gemfile\.lock|sbom|dependency-check)",
        "bad": None, "scope": "all", "confidence": "Low",
        "advice": "Check dependencies for known CVEs (SCA) and pin versions; "
                  "produce an SBOM.",
    },
    {
        "id": "logging",
        "keywords": ["log", "logging", "error handling", "exception", "audit",
                     "event", "correlate"],
        "good": r"\b(winston|bunyan|log4j|logback|slf4j|logging\.|logger\.|"
                r"audit.*log|structured.*log)\b",
        "bad": r"(console\.log|logger?\.(info|debug|warn|error)|print)\s*\("
               r".*(password|secret|api[_-]?key|token)",
        "scope": "code", "confidence": "Low",
        "advice": "Confirm security events are logged, logs are protected, and "
                  "secrets are never logged.",
    },
    {
        "id": "webrtc",
        "keywords": ["webrtc", "turn", "dtls", "srtp", "signaling"],
        "good": r"\b(webrtc|rtcpeerconnection|turn:|dtls|srtp|signaling)\b",
        "bad": None, "scope": "code", "confidence": "Low",
        "advice": "Verify DTLS-SRTP, authenticated TURN and signaling security.",
    },
]


def load_asvs_requirements(csv_path):
    with open(csv_path, encoding="utf-8") as f:
        return list(csv.DictReader(f))


def iter_source_files(source_dir, exts):
    for path in source_dir.rglob("*"):
        if not path.is_file():
            continue
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if path.suffix.lower() not in exts:
            continue
        try:
            if path.stat().st_size > MAX_BYTES:
                continue
        except OSError:
            continue
        yield path


class CodeIndex:
    """Reads every candidate file once and caches its text for regex search."""

    def __init__(self, source_dir):
        self.source_dir = Path(source_dir)
        self._cache = {}   # path -> text
        for path in iter_source_files(self.source_dir, ALL_EXTS):
            try:
                self._cache[path] = path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue

    def search(self, pattern, scope):
        """Return {relpath: [line numbers]} for files matching pattern."""
        if not pattern:
            return {}
        if scope == "code":
            exts = CODE_EXTS
        elif scope == "config":
            exts = CONFIG_EXTS
        else:
            exts = ALL_EXTS
        rx = re.compile(pattern, re.IGNORECASE)
        hits = {}
        for path, text in self._cache.items():
            if path.suffix.lower() not in exts:
                continue
            lines = [i + 1 for i, ln in enumerate(text.splitlines()) if rx.search(ln)]
            if lines:
                rel = str(path.relative_to(self.source_dir))
                hits[rel] = lines[:20]
        return hits


def rule_for(desc):
    d = desc.lower()
    for rule in RULES:
        if any(k in d for k in rule["keywords"]):
            return rule
    return None


def evidence_str(hits):
    items = list(hits.items())[:MAX_EVIDENCE_FILES]
    parts = [f"{f} (lines {', '.join(map(str, lns[:5]))}{'…' if len(lns) > 5 else ''})"
             for f, lns in items]
    extra = len(hits) - len(items)
    if extra > 0:
        parts.append(f"+{extra} more file(s)")
    return "; ".join(parts)


def analyze(source_path, requirements):
    """Return (findings, risk_indicators).

    A requirement row reports only positive-evidence status (Evidence / None /
    Manual) — it never inherits a 'risk' verdict from a shared keyword bucket,
    which would mislabel dozens of unrelated requirements. Dangerous patterns
    are instead collected once, per rule area, as standalone risk indicators.
    """
    index = CodeIndex(source_path)
    findings = []
    risk_cache = {}   # rule id -> {relpath: [lines]} (searched once per rule)
    risk_indicators = []
    seen_risk_rules = set()

    for req in requirements:
        desc = req["req_description"]
        rule = rule_for(desc)
        status, confidence, notes, advice, evidence = ST_MANUAL, "-", \
            "No automated rule for this requirement.", \
            "Review code, configuration and documentation; test the control.", ""
        if rule:
            advice = rule["advice"]
            confidence = rule["confidence"]
            good = index.search(rule["good"], rule["scope"])
            if good:
                status = ST_EVIDENCE
                notes = "Evidence of a relevant control found; confirm it is " \
                        "correctly applied."
                evidence = evidence_str(good)
            else:
                status = ST_NONE
                notes = "No relevant pattern found. This may be a gap or simply " \
                        "not applicable to this codebase."
            # Collect risk indicators once per rule area (not per requirement).
            if rule.get("bad") and rule["id"] not in seen_risk_rules:
                seen_risk_rules.add(rule["id"])
                bad = index.search(rule["bad"], rule["scope"])
                if bad:
                    risk_cache[rule["id"]] = bad
                    risk_indicators.append({
                        "area": rule["id"],
                        "chapter": f"{req['chapter_id']}: {req['chapter_name']}",
                        "advice": rule["advice"],
                        "evidence": evidence_str(bad),
                        "files": bad,
                    })
        findings.append({
            "chapter_id": req["chapter_id"], "chapter_name": req["chapter_name"],
            "section_id": req["section_id"], "section_name": req["section_name"],
            "req_id": req["req_id"], "req_description": desc,
            "status": status, "confidence": confidence,
            "rule": rule["id"] if rule else None,
            "notes": notes, "evidence": evidence, "recommendation": advice,
        })
    return findings, risk_indicators


def summarize(findings):
    s = {ST_EVIDENCE: 0, ST_NONE: 0, ST_MANUAL: 0}
    for f in findings:
        s[f["status"]] = s.get(f["status"], 0) + 1
    return s


# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------
def write_json(findings, risk_indicators, path, project):
    summary = summarize(findings)
    summary["risk_indicators"] = len(risk_indicators)
    doc = {
        "tool": "asvs-triage",
        "disclaimer": "Keyword-based triage, not a verified audit. Every status "
                      "requires manual confirmation.",
        "project": project,
        "generated": datetime.datetime.now().isoformat(timespec="seconds"),
        "summary": summary,
        "risk_indicators": risk_indicators,
        "findings": findings,
    }
    with open(path, "w", encoding="utf-8") as f:
        json.dump(doc, f, indent=2)
    print(f"[+] JSON written: {os.path.abspath(path)}")


def _h(x):
    return html.escape(str(x), quote=True)


STATUS_CLASS = {ST_EVIDENCE: "evi", ST_RISK: "risk", ST_NONE: "none", ST_MANUAL: "manual"}
STATUS_ICON = {ST_EVIDENCE: "🔎", ST_RISK: "⚠️", ST_NONE: "▢", ST_MANUAL: "📝"}


def write_html(findings, risk_indicators, output_file, project):
    s = summarize(findings)
    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    chapters = OrderedDict()
    for f in findings:
        chapters.setdefault(f["chapter_id"], f["chapter_name"])

    out = []
    out.append("<!DOCTYPE html><html><head><meta charset='utf-8'>")
    out.append("<title>OWASP ASVS 5.0 Triage Report</title>")
    out.append("<style>"
               "body{font-family:'Segoe UI',Arial,sans-serif;background:#f4f6fa;margin:0;color:#1a2330}"
               "h1,h2,h3{color:#1a237e}#cover{background:#1a237e;color:#fff;padding:40px 0;text-align:center}"
               "#cover h1{font-size:2.3em;margin:0}.meta{margin-top:12px;font-size:1.05em}"
               ".wrap{max-width:1000px;margin:28px auto;background:#fff;padding:28px 36px;border-radius:12px;box-shadow:0 2px 12px #0002}"
               ".disc{background:#fff8e1;border-left:4px solid #f9a825;padding:12px 16px;margin:16px 0;border-radius:6px}"
               "table{border-collapse:collapse;width:100%;margin:18px 0}th,td{border:1px solid #cfd6e4;padding:8px 10px;vertical-align:top;font-size:0.93em}"
               "th{background:#e3eafc;text-align:left}tr:nth-child(even){background:#f8fafc}"
               ".sec{background:#eef2fb;font-weight:bold;padding:6px 10px;margin-top:10px}"
               ".evi{background:#e8f5e9}.risk{background:#ffebee}.none{background:#fafafa}.manual{background:#fffde7}"
               ".pill{display:inline-block;padding:1px 8px;border-radius:10px;font-size:0.8em;font-weight:600}"
               ".c-High{background:#c8e6c9}.c-Medium{background:#fff3c4}.c-Low{background:#ffe0b2}"
               "a{color:#1976d2;text-decoration:none}a:hover{text-decoration:underline}"
               ".foot{text-align:center;color:#888;margin:32px 0;font-size:0.9em}"
               "</style>")
    out.append("<script src='https://cdn.jsdelivr.net/npm/chart.js'></script></head><body>")
    out.append("<div id='cover'><h1>OWASP ASVS 5.0 Triage Report</h1>")
    out.append(f"<div class='meta'><b>Project:</b> {_h(project)} &nbsp;|&nbsp; <b>Date:</b> {now}</div>")
    out.append(f"<div class='meta'>{len(findings)} requirements &nbsp;|&nbsp; "
               f"🔎 {s[ST_EVIDENCE]} evidence &nbsp; ▢ {s[ST_NONE]} none &nbsp; "
               f"📝 {s[ST_MANUAL]} manual &nbsp;|&nbsp; ⚠️ {len(risk_indicators)} "
               f"risk indicator(s)</div></div>")

    out.append("<div class='wrap'>")
    out.append("<div class='disc'><b>How to read this report.</b> This is an "
               "automated, keyword-based <i>triage</i> aid — not a verified ASVS "
               "audit. Requirement rows show only positive evidence: "
               "<b>Evidence Found</b> means a relevant pattern exists, not that "
               "the control is correct; <b>No Evidence</b> may be a real gap or "
               "simply not applicable. Dangerous patterns are listed separately "
               "as <b>Risk Indicators</b> below. Confirm every row manually "
               "against the official standard.</div>")
    out.append("<div style='max-width:360px;margin:8px auto'><canvas id='chart'></canvas></div>")

    if risk_indicators:
        out.append("<h2>⚠️ Risk Indicators</h2>")
        out.append("<p>Dangerous patterns found in the codebase (facts, not "
                   "per-requirement verdicts). Inspect these first.</p>")
        out.append("<table><tr><th>Area</th><th>Related chapter</th>"
                   "<th>Evidence</th><th>What to check</th></tr>")
        for r in risk_indicators:
            out.append(
                f"<tr class='risk'><td>{_h(r['area'])}</td>"
                f"<td>{_h(r['chapter'])}</td><td>{_h(r['evidence'])}</td>"
                f"<td>{_h(r['advice'])}</td></tr>")
        out.append("</table>")

    out.append("<h2>Contents</h2><ul>")
    for cid, cname in chapters.items():
        out.append(f"<li><a href='#ch{_h(cid)}'>{_h(cid)}: {_h(cname)}</a></li>")
    out.append("</ul></div>")

    out.append("<div class='wrap'>")
    last_ch = last_sec = None
    open_table = False
    for f in findings:
        if f["chapter_id"] != last_ch:
            if open_table:
                out.append("</table>"); open_table = False
            out.append(f"<h2 id='ch{_h(f['chapter_id'])}'>{_h(f['chapter_id'])}: {_h(f['chapter_name'])}</h2>")
            last_ch, last_sec = f["chapter_id"], None
        if f["section_id"] != last_sec:
            if open_table:
                out.append("</table>"); open_table = False
            out.append(f"<div class='sec'>{_h(f['section_id'])}: {_h(f['section_name'])}</div>")
            out.append("<table><tr><th>ID</th><th>Requirement</th><th>Status</th>"
                       "<th>Conf.</th><th>Evidence</th><th>What to verify</th></tr>")
            open_table = True
            last_sec = f["section_id"]
        cls = STATUS_CLASS[f["status"]]
        icon = STATUS_ICON[f["status"]]
        conf = f["confidence"]
        conf_html = f"<span class='pill c-{_h(conf)}'>{_h(conf)}</span>" if conf != "-" else ""
        out.append(
            f"<tr class='{cls}'><td>{_h(f['req_id'])}</td>"
            f"<td>{_h(f['req_description'])}</td>"
            f"<td>{icon} {_h(f['status'])}</td>"
            f"<td>{conf_html}</td>"
            f"<td>{_h(f['evidence'])}</td>"
            f"<td>{_h(f['recommendation'])}</td></tr>"
        )
    if open_table:
        out.append("</table>")
    out.append("</div>")

    out.append(f"<div class='foot'>Generated {now} by asvs-triage — "
               "map findings to the official "
               "<a href='https://github.com/OWASP/ASVS'>OWASP/ASVS</a> standard.</div>")
    out.append("<script>new Chart(document.getElementById('chart'),{type:'doughnut',"
               "data:{labels:['Evidence','None','Manual'],datasets:[{data:["
               f"{s[ST_EVIDENCE]},{s[ST_NONE]},{s[ST_MANUAL]}],"
               "backgroundColor:['#43a047','#9e9e9e','#fbc02d']}]},"
               "options:{plugins:{legend:{position:'bottom'}}}});</script>")
    out.append("</body></html>")

    with open(output_file, "w", encoding="utf-8") as fh:
        fh.write("\n".join(out))
    print(f"[+] HTML report written: {os.path.abspath(output_file)}")


def main():
    p = argparse.ArgumentParser(
        description="OWASP ASVS 5.0 keyword triage tool (not a verified audit).")
    p.add_argument("source_path", help="Source code directory to analyze.")
    p.add_argument("--output", default="asvs_report.html", help="HTML report path.")
    p.add_argument("--json", default=None,
                   help="JSON output path (default: alongside --output).")
    p.add_argument("--csv", default=CSV_FILE, help="Path to the ASVS CSV file.")
    p.add_argument("--project", default=None,
                   help="Project name for the report (default: source dir name).")
    args = p.parse_args()

    if not os.path.isdir(args.source_path):
        p.error(f"source_path is not a directory: {args.source_path}")
    if not os.path.isfile(args.csv):
        p.error(f"ASVS CSV not found: {args.csv} (pass --csv or place it here)")

    project = args.project or os.path.basename(os.path.abspath(args.source_path.rstrip("/")))
    json_path = args.json or (os.path.splitext(args.output)[0] + ".json")

    print(f"[*] Loading ASVS requirements from: {args.csv}")
    requirements = load_asvs_requirements(args.csv)
    print(f"[*] {len(requirements)} requirements loaded. Indexing source...")
    findings, risk_indicators = analyze(args.source_path, requirements)
    s = summarize(findings)
    print(f"[*] Done: {s[ST_EVIDENCE]} evidence, {s[ST_NONE]} none, "
          f"{s[ST_MANUAL]} manual, {len(risk_indicators)} risk indicator(s).")
    write_html(findings, risk_indicators, args.output, project)
    write_json(findings, risk_indicators, json_path, project)


if __name__ == "__main__":
    main()
