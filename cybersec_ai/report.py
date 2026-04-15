from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone

from .ollama_client import OllamaConfig, generate_markdown
from .rag import Retriever, format_context


SYSTEM_PROMPT = """You are a cybersecurity assistant.

Hard rules:
- Be evidence-first. Only claim a finding if the provided context contains supporting evidence.
- Do mention the CVE numbers in the report.
- Do mention the line number in the report.
- Clearly indicate "what is" and where is it in the given report , also can give a refrence from the report.
- Evidence must be exact quotes from context (verbatim). Do not paraphrase evidence.
- strictly : Format evidence as markdown blockquotes, one per line, like:
  > exact line here
- If evidence is insufficient, say so and suggest how to verify.
- Do provide exploitation steps so the eexpert can mitigat them. Provide defensive remediation and verification steps only.
- Do NOT invent or guess facts (timestamps, vulnerability counts, hostnames/IPs, CVEs, versions). If it's not in the context, say "Not in provided input".
- Keep output structured and actionable.
"""


@dataclass(frozen=True)
class ReportRequest:
    target: str
    raw_input_type: str
    max_findings: int = 50  # change this to 50 to get more findings , it was 12 before


def build_report_prompt(
    *,
    req: ReportRequest,
    context: str,
) -> str:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    return f"""Create a comprehensive cybersecurity report.

Target: {req.target}
Input type (best-effort): {req.raw_input_type}
Time (report generation): {now}

Use ONLY the context below as evidence.
If a section is not supported by the context, include it but write "Not in provided input".

## Context
{context}

## Output format (markdown) — MUST FOLLOW EXACTLY

### Executive summary
- (3-6 bullets)

### Key findings
(Max {req.max_findings}. If fewer, output fewer.)

For each finding use EXACTLY this shape:

#### <Finding title>
- Severity: <Low|Medium|High|Critical> — <1 short reason>
- Evidence:
  > <verbatim line from context>
  > <verbatim line from context>
- Impact: <defensive framing>
- Recommendations:
  - <bullet>
  - <bullet>
- Verification:
  - <safe check or command>

### Observations
- Services/versions: ...
- Interesting headers/cookies: ...
- Potential misconfigurations: ...

### What to collect next
- (5-10 bullets, defensive only)
"""


def generate_report_markdown(
    *,
    req: ReportRequest,
    retriever: Retriever,
    config: OllamaConfig,
) -> str:
    queries = [
        "List all open ports, services, protocol names, versions, banners, and host identity details from the scan.",
        "Identify externally exposed attack surface: internet-facing services, admin interfaces, and unusual ports.",
        "Find explicit evidence of outdated software, weak configurations, and potential vulnerability indicators.",
        "Extract HTTP findings: server headers, redirects, CORS behavior, cookies, and missing security header evidence.",
        "Extract TLS/SSL findings: certificate subject/SAN, validity dates, protocol clues, ALPN, and time skew lines.",
        "Find authentication/session risks: anonymous or weak auth signs, FTP exposure, session/cookie weaknesses.",
        "Find information disclosure evidence: hostnames, internal IPs, software fingerprints, stack/version leakage.",
        "Find scan-quality caveats and confidence limits: incomplete fingerprinting, missing closed ports, ambiguous matches.",
        "Extract network path and reachability context: latency, network distance, traceroute hops, routing observations.",
        "Map findings to defensive priorities: what to fix first, likely impact, and safe verification checks with evidence.",
    ]
    context_chunks = []
    seen_ids: set[str] = set()
    for q in queries:
        for c in retriever.query(q, top_k=8):
            if c.id not in seen_ids:
                seen_ids.add(c.id)
                context_chunks.append(c)

    context = format_context(context_chunks)
    prompt = build_report_prompt(req=req, context=context)
    return generate_markdown(prompt, config=config, system=SYSTEM_PROMPT)
