from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Iterable


@dataclass(frozen=True)
class Finding:
    title: str
    severity: str
    severity_reason: str
    evidence: list[str]
    impact: str
    recommendations: list[str]
    verification: list[str]


_PORT_LINE = re.compile(r"^(?P<port>\d+)/tcp\s+open\s+(?P<service>\S+)\s*(?P<version>.*)$")


def _quote_lines(lines: Iterable[str], *, max_lines: int = 6) -> list[str]:
    out: list[str] = []
    for line in lines:
        line = line.rstrip("\n")
        if not line:
            continue
        out.append(line)
        if len(out) >= max_lines:
            break
    return out


def parse_nmap(text: str) -> dict:
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")

    header = next((l for l in lines if l.startswith("Nmap scan report for ")), "")
    host_up = next((l for l in lines if l.startswith("Host is up")), "")
    not_shown = next((l for l in lines if l.startswith("Not shown: ")), "")
    done = next((l for l in lines if l.startswith("Nmap done: ")), "")

    ports: list[dict] = []
    i = 0
    while i < len(lines):
        m = _PORT_LINE.match(lines[i])
        if not m:
            i += 1
            continue
        start = i
        i += 1
        block: list[str] = [lines[start]]
        while i < len(lines):
            if _PORT_LINE.match(lines[i]) or lines[i].startswith("Warning: ") or lines[i].startswith("OS fingerprint") or lines[i].startswith("TRACEROUTE"):
                break
            if lines[i].strip() != "":
                block.append(lines[i])
            i += 1
        ports.append(
            {
                "port": int(m.group("port")),
                "service": m.group("service"),
                "version": m.group("version").strip(),
                "block": block,
            }
        )

    os_warn = next((l for l in lines if l.startswith("Warning: OSScan")), "")
    os_incomplete = next((l for l in lines if l.startswith("OS fingerprint not ideal")), "")
    service_info = next((l for l in lines if l.startswith("Service Info: ")), "")

    return {
        "header": header,
        "host_up": host_up,
        "not_shown": not_shown,
        "done": done,
        "ports": ports,
        "os_warn": os_warn,
        "os_incomplete": os_incomplete,
        "service_info": service_info,
    }


def build_offline_findings(parsed: dict) -> list[Finding]:
    findings: list[Finding] = []
    ports = parsed.get("ports", [])

    if ports:
        port_lines = [p["block"][0] for p in ports if p.get("block")]
        findings.append(
            Finding(
                title=f"Exposed services: {', '.join(str(p['port']) + '/tcp' for p in ports)}",
                severity="Medium",
                severity_reason="Multiple network services are reachable and should be minimized/hardened.",
                evidence=_quote_lines(port_lines, max_lines=10),
                impact="Expanded attack surface (service misconfigurations, weak auth, outdated components).",
                recommendations=[
                    "Restrict access (firewall / allowlist) to only required ports.",
                    "Disable services that are not needed.",
                    "Ensure strong authentication and logging on exposed services.",
                ],
                verification=[
                    "Confirm each open port is required for business use.",
                    "Re-scan after firewall changes to ensure only intended ports are exposed.",
                ],
            )
        )

    # HTTP redirect / headers / CORS
    http80 = next((p for p in ports if p["port"] == 80), None)
    if http80:
        interesting = [l for l in http80["block"] if "Did not follow redirect" in l or "http-server-header" in l or "http-cors" in l]
        if interesting:
            findings.append(
                Finding(
                    title="HTTP service exposes server details and permissive CORS (port 80)",
                    severity="Low",
                    severity_reason="Information disclosure / broad CORS can increase risk depending on app behavior.",
                    evidence=_quote_lines([http80["block"][0], *interesting], max_lines=10),
                    impact="May aid reconnaissance; permissive CORS can be risky if combined with credentialed requests.",
                    recommendations=[
                        "Review whether CORS policy should be restricted to trusted origins.",
                        "Minimize server banner exposure where feasible.",
                        "Ensure HTTP redirects to HTTPS are enforced and HSTS is enabled (if applicable).",
                    ],
                    verification=[
                        "Fetch headers and confirm CORS response headers for sensitive endpoints.",
                        "Check if HTTP is strictly redirected to HTTPS for all paths.",
                    ],
                )
            )

    # TLS ALPN on 8443
    p8443 = next((p for p in ports if p["port"] == 8443), None)
    if p8443:
        alpn = [l for l in p8443["block"] if "tls-alpn" in l or l.strip() in {"h2", "http/1.1"}]
        if alpn:
            findings.append(
                Finding(
                    title="TLS service on 8443 supports HTTP/2 (ALPN)",
                    severity="Info",
                    severity_reason="Protocol detail; not a vulnerability by itself.",
                    evidence=_quote_lines([p8443["block"][0], *alpn], max_lines=10),
                    impact="Protocol support can affect security headers, cipher selection, and proxy behavior.",
                    recommendations=[
                        "Ensure TLS configuration follows modern best practices (strong ciphers, modern TLS versions).",
                        "Run a TLS configuration review using defensive scanners.",
                    ],
                    verification=[
                        "Use a TLS scanner (defensive) to verify protocol versions/ciphers and certificate chain.",
                    ],
                )
            )

    # OS scan unreliable
    if parsed.get("os_warn") or parsed.get("os_incomplete"):
        ev = [e for e in [parsed.get("os_warn", ""), parsed.get("os_incomplete", ""), parsed.get("service_info", "")] if e]
        findings.append(
            Finding(
                title="OS detection unreliable (incomplete fingerprint)",
                severity="Info",
                severity_reason="Affects accuracy of host identification; not a direct vulnerability.",
                evidence=_quote_lines(ev, max_lines=10),
                impact="May lead to incorrect assumptions about OS/service exposure during assessment.",
                recommendations=[
                    "If needed, re-scan with at least one known closed port (or adjust scan technique) to improve fingerprinting.",
                    "Corroborate OS/service details via authenticated inventory or host-based checks.",
                ],
                verification=[
                    "Re-run Nmap with options that improve OS detection (defensive) and compare results.",
                ],
            )
        )

    return findings


def render_markdown_report(*, target: str, raw_text: str) -> str:
    parsed = parse_nmap(raw_text)
    findings = build_offline_findings(parsed)

    summary_lines: list[str] = []
    if parsed.get("header"):
        summary_lines.append(parsed["header"])
    if parsed.get("host_up"):
        summary_lines.append(parsed["host_up"])
    if parsed.get("not_shown"):
        summary_lines.append(parsed["not_shown"])
    if parsed.get("done"):
        summary_lines.append(parsed["done"])

    md: list[str] = []
    md.append("### Executive summary")
    if summary_lines:
        for s in _quote_lines(summary_lines, max_lines=6):
            md.append(f"- {s}")
    else:
        md.append("- Not in provided input")

    md.append("")
    md.append("### Key findings")
    if not findings:
        md.append("- Not in provided input")
    else:
        for f in findings:
            md.append("")
            md.append(f"#### {f.title}")
            md.append(f"- Severity: {f.severity} — {f.severity_reason}")
            md.append("- Evidence:")
            if f.evidence:
                for e in f.evidence:
                    md.append(f"  > {e}")
            else:
                md.append("  > Not in provided input")
            md.append(f"- Impact: {f.impact}")
            md.append("- Recommendations:")
            for r in f.recommendations:
                md.append(f"  - {r}")
            md.append("- Verification:")
            for v in f.verification:
                md.append(f"  - {v}")

    md.append("")
    md.append("### Observations")
    md.append(f"- Services/versions: {', '.join(_quote_lines([p['block'][0] for p in parsed.get('ports', []) if p.get('block')], max_lines=10)) or 'Not in provided input'}")
    md.append("- Interesting headers/cookies: Not in provided input")
    md.append("- Potential misconfigurations: " + ("OS detection unreliable (see finding)" if parsed.get("os_warn") or parsed.get("os_incomplete") else "Not in provided input"))

    md.append("")
    md.append("### What to collect next")
    md.append("- HTTP response headers for key pages/endpoints (especially security headers and cookies).")
    md.append("- Application technology stack and versions (from authenticated sources if possible).")
    md.append("- TLS scan results for 443/8443 (protocols, ciphers, chain, expiration).")
    md.append("- Whether FTP/FTPS is required; if yes, configuration details (auth, passive mode, logging).")
    md.append("- WAF/proxy/CDN presence and origin exposure details (if applicable).")

    return "\n".join(md).rstrip() + "\n"

