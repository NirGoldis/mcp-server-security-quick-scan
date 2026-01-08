from __future__ import annotations

import re
import json
from dataclasses import dataclass
from collections import Counter, defaultdict
from typing import Any, Dict, List, Optional, Tuple

from mcp.server.fastmcp import FastMCP

# IMPORTANT:
# For STDIO MCP servers, NEVER print to stdout. It will corrupt JSON-RPC.
# If you need debugging, write to stderr (e.g., via logging with StreamHandler(sys.stderr)).

mcp = FastMCP("security-quick-scan", json_response=True)


# ---------- Simple log heuristics (demo-friendly) ----------
@dataclass
class Finding:
    severity: str
    type: str
    count: int
    evidence: List[str]
    recommendations: List[str]


IP_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d?\d)\b")
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")

FAILED_LOGIN_RE = re.compile(r"(failed password|authentication failure|invalid user|login failed)", re.IGNORECASE)
SUDO_FAIL_RE = re.compile(r"(sudo:.*authentication failure|pam_authenticate.*failed)", re.IGNORECASE)
HTTP_401_403_RE = re.compile(r"\s(401|403)\s")
SQLI_HINT_RE = re.compile(r"(\bunion\b.*\bselect\b|or\s+1=1|information_schema|sleep\(\d+\))", re.IGNORECASE)
CMD_INJECTION_HINT_RE = re.compile(r"(;\s*cat\s+|;\s*whoami|&&\s*whoami|\|\s*whoami)", re.IGNORECASE)
AWS_KEY_HINT_RE = re.compile(r"\bAKIA[0-9A-Z]{16}\b")
JWT_HINT_RE = re.compile(r"\beyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}\b")

def _safe_snip(line: str, max_len: int = 220) -> str:
    line = line.strip().replace("\t", " ")
    if len(line) > max_len:
        return line[: max_len - 3] + "..."
    return line

def _extract_ips(line: str) -> List[str]:
    return IP_RE.findall(line)

def _scan_lines(lines: List[str], top_n: int = 5) -> List[Finding]:
    failed_login_by_ip = Counter()
    http_401_403_by_ip = Counter()
    suspicious_payloads = []
    secret_leaks = []

    sudo_fails = 0
    total_failed_login = 0
    total_401_403 = 0

    for raw in lines:
        line = raw.rstrip("\n")

        ips = _extract_ips(line)

        if FAILED_LOGIN_RE.search(line):
            total_failed_login += 1
            for ip in ips:
                failed_login_by_ip[ip] += 1

        if SUDO_FAIL_RE.search(line):
            sudo_fails += 1

        if HTTP_401_403_RE.search(line):
            total_401_403 += 1
            for ip in ips:
                http_401_403_by_ip[ip] += 1

        if SQLI_HINT_RE.search(line) or CMD_INJECTION_HINT_RE.search(line):
            suspicious_payloads.append(_safe_snip(line))

        if AWS_KEY_HINT_RE.search(line) or JWT_HINT_RE.search(line):
            secret_leaks.append(_safe_snip(line))

    findings: List[Finding] = []

    # 1) Brute force / auth failures
    if total_failed_login >= 5:
        top = failed_login_by_ip.most_common(top_n)
        evidence = [f"{ip}: {cnt} failed logins" for ip, cnt in top] or ["Failed logins detected (no IPs found)."]
        findings.append(
            Finding(
                severity="high" if total_failed_login >= 20 else "medium",
                type="auth_failed_login_spike",
                count=total_failed_login,
                evidence=evidence,
                recommendations=[
                    "Rate-limit / lockout policy for repeated failures.",
                    "Enable MFA where possible.",
                    "Check whether the top IPs belong to known scanners / unexpected geos.",
                ],
            )
        )

    # 2) Privilege escalation hints
    if sudo_fails >= 3:
        findings.append(
            Finding(
                severity="medium",
                type="sudo_auth_failures",
                count=sudo_fails,
                evidence=["Multiple sudo authentication failures observed."],
                recommendations=[
                    "Review privileged access policies and sudoers configuration.",
                    "Alert on repeated sudo failures per user/host.",
                ],
            )
        )

    # 3) HTTP 401/403 bursts
    if total_401_403 >= 10:
        top = http_401_403_by_ip.most_common(top_n)
        evidence = [f"{ip}: {cnt} HTTP 401/403" for ip, cnt in top] or ["401/403 bursts detected (no IPs found)."]
        findings.append(
            Finding(
                severity="medium",
                type="http_authz_denied_burst",
                count=total_401_403,
                evidence=evidence,
                recommendations=[
                    "Check for credential stuffing / token abuse patterns.",
                    "Consider WAF rules for repeated 401/403 from same IP.",
                ],
            )
        )

    # 4) Suspicious payloads (SQLi / command injection hints)
    if suspicious_payloads:
        findings.append(
            Finding(
                severity="high" if len(suspicious_payloads) >= 5 else "medium",
                type="suspicious_payloads",
                count=len(suspicious_payloads),
                evidence=suspicious_payloads[:top_n],
                recommendations=[
                    "Validate/escape inputs and ensure parameterized queries.",
                    "Add WAF signatures and monitor endpoints receiving these patterns.",
                ],
            )
        )

    # 5) Possible secrets in logs
    if secret_leaks:
        findings.append(
            Finding(
                severity="high",
                type="possible_secret_leak_in_logs",
                count=len(secret_leaks),
                evidence=secret_leaks[:top_n],
                recommendations=[
                    "Remove/Mask tokens and keys in logging.",
                    "Rotate affected credentials immediately if real.",
                    "Add log redaction middleware.",
                ],
            )
        )

    return findings


@mcp.tool()
def security_quick_scan(
    log_text: Optional[str] = None,
    file_path: Optional[str] = None,
    top_n: int = 5,
) -> Dict[str, Any]:
    """
    Quick security scan over logs/events. Provide either log_text OR file_path.
    Returns structured findings: severity/type/count/evidence/recommendations.
    """
    if not log_text and not file_path:
        return {
            "ok": False,
            "error": "Provide either log_text or file_path."
        }

    if file_path:
        # Read local file (the MCP server runs on YOUR machine)
        with open(file_path, "r", encoding="utf-8", errors="replace") as f:
            lines = f.readlines()
    else:
        lines = (log_text or "").splitlines(True)

    findings = _scan_lines(lines, top_n=top_n)

    # Sort: high -> medium -> low
    sev_rank = {"high": 0, "medium": 1, "low": 2}
    findings_sorted = sorted(findings, key=lambda x: (sev_rank.get(x.severity, 9), -x.count))

    return {
        "ok": True,
        "summary": {
            "total_lines": len(lines),
            "findings": len(findings_sorted),
            "highest_severity": (findings_sorted[0].severity if findings_sorted else "none"),
        },
        "findings": [f.__dict__ for f in findings_sorted],
    }


def main() -> None:
    # Run as a stdio MCP server
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
