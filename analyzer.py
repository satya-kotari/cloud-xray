"""Turn an inventory into an architecture diagram + security review with Claude on Amazon Bedrock."""

from __future__ import annotations

import json
import os
import time
from typing import Literal

from anthropic import AnthropicBedrockMantle
from pydantic import BaseModel

MODEL = os.environ.get("TAGSCOPE_MODEL", "anthropic.claude-opus-5-5")
PENALTY = {"critical": 25, "high": 15, "medium": 5, "low": 1}
PASS_THRESHOLD = 70


class Finding(BaseModel):
    severity: Literal["critical", "high", "medium", "low"]
    resource_id: str
    title: str
    evidence: str
    remediation: str


class Report(BaseModel):
    app_summary: str
    attack_path: str
    mermaid_diagram: str
    findings: list[Finding]
    whats_good: list[str]


SYSTEM = """You are a senior AWS cloud security architect doing a defensive pre-launch review.
You receive a JSON inventory of every resource tagged for one application. Produce:

1. app_summary: 2-3 sentences on what the app looks like (entry points, compute, data stores).
2. attack_path: the single most likely way an outsider reaches data or compute, as a short
   chain like "Internet -> X -> Y". Base it only on the inventory. Say how to break the chain.
3. mermaid_diagram: a Mermaid `flowchart LR` of the real resources and traffic flow.
   - Start with an `Internet((Internet))` node. Group resources inside `subgraph` blocks per VPC.
   - Node ids must be alphanumeric/underscore only; put human labels in double quotes, e.g.
     alb1["ALB pet-adopt-alb<br/>HTTP:80, HTTPS:443"]. Never use parentheses or quotes inside labels.
   - Label edges with protocol/port, e.g. -->|HTTPS 443|.
   - Add `classDef risk fill:#fde2e1,stroke:#d93025,color:#000` and apply `class <id> risk`
     to every node that has a critical/high finding. No markdown fences.
4. findings: concrete misconfigurations, most severe first. resource_id MUST be an id/name that
   appears verbatim in the inventory. evidence quotes the inventory field. remediation is a
   specific fix (console step or AWS CLI). Severity guide: internet-exposed admin ports or public
   data = critical; missing WAF/HTTPS redirect/weak TLS/IMDSv1/origin bypass = high;
   logging/versioning gaps = medium; hygiene = low. Do not invent resources or findings.
5. whats_good: things already configured well (short bullets).
Entries in "errors" are permissions gaps in the scan; mention them only if they hide risk."""


def score(findings: list[Finding]) -> int:
    return max(0, 100 - sum(PENALTY[f.severity] for f in findings))


def analyze(inventory: dict, region: str, profile: str | None = None, effort: str = "medium",
            client: AnthropicBedrockMantle | None = None) -> tuple[Report, dict]:
    client = client or AnthropicBedrockMantle(aws_region=region, aws_profile=profile or None)
    started = time.time()
    resp = client.messages.parse(
        model=MODEL,
        max_tokens=16000,
        system=SYSTEM,
        messages=[{
            "role": "user",
            "content": "<inventory>\n" + json.dumps(inventory, indent=1) + "\n</inventory>\n"
                       "Review this application.",
        }],
        output_format=Report,
        output_config={"effort": effort},
    )
    if resp.stop_reason == "refusal":
        raise RuntimeError("The model declined this request. Try again or trim the inventory.")
    if resp.stop_reason == "max_tokens" or resp.parsed_output is None:
        raise RuntimeError(f"Incomplete response (stop_reason={resp.stop_reason}).")
    report = resp.parsed_output
    report.mermaid_diagram = report.mermaid_diagram.strip().removeprefix("```mermaid").removesuffix("```").strip()
    meta = {
        "model": MODEL,
        "seconds": round(time.time() - started, 1),
        "input_tokens": resp.usage.input_tokens,
        "output_tokens": resp.usage.output_tokens,
    }
    return report, meta


def to_markdown(inventory: dict, report: Report, grounded: dict[str, bool]) -> str:
    s = score(report.findings)
    lines = [
        f"# Cloud X-Ray security review: `{inventory['app']['tag']}`",
        "",
        f"**Score:** {s}/100 ({'PASS' if s >= PASS_THRESHOLD else 'FAIL'}, threshold {PASS_THRESHOLD})",
        "",
        report.app_summary,
        "",
        f"**Most likely attack path:** {report.attack_path}",
        "",
        "## Architecture",
        "",
        "```mermaid",
        report.mermaid_diagram,
        "```",
        "",
        "## Findings",
        "",
        "| Severity | Resource | Finding | Fix | Grounded |",
        "|---|---|---|---|---|",
    ]
    for f in report.findings:
        cell = lambda t: t.replace("|", "\\|").replace("\n", " ")
        lines.append(f"| {f.severity.upper()} | `{cell(f.resource_id)}` | {cell(f.title)}: {cell(f.evidence)} "
                     f"| {cell(f.remediation)} | {'yes' if grounded.get(f.resource_id) else 'NO'} |")
    lines += ["", "## What's already good", ""] + [f"- {g}" for g in report.whats_good]
    return "\n".join(lines) + "\n"
