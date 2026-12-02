import json
from pathlib import Path

import httpx2
from anthropic import AnthropicBedrockMantle

from analyzer import Report, analyze, score
from collector import redact_account_ids, resource_ids

INV = json.loads((Path(__file__).parent.parent / "sample_inventory.json").read_text())


def test_redact_and_ids():
    assert "999988887777" not in json.dumps(redact_account_ids({"a": "arn:aws:iam::999988887777:role/x"}))
    assert {"sg-0web000000000002", "pet-adopt-uploads", "E2PETADOPT0001"} <= resource_ids(INV)


def test_analyze_request_and_parse():
    seen = {}
    report = {"app_summary": "s", "attack_path": "Internet -> ALB", "mermaid_diagram": "flowchart LR\nA-->B",
              "findings": [{"severity": "critical", "resource_id": "sg-0web000000000002", "title": "t",
                            "evidence": "e", "remediation": "r"}], "whats_good": ["x"]}

    def handler(req):
        seen.update(json.loads(req.content))
        return httpx2.Response(200, json={
            "id": "msg_1", "type": "message", "role": "assistant", "model": "m", "stop_reason": "end_turn",
            "stop_sequence": None, "content": [{"type": "text", "text": json.dumps(report)}],
            "usage": {"input_tokens": 10, "output_tokens": 20}})

    client = AnthropicBedrockMantle(skip_auth=True, base_url="http://mock",
                                    http_client=httpx2.Client(transport=httpx2.MockTransport(handler)))
    r, meta = analyze(INV, "us-east-1", client=client)
    assert isinstance(r, Report) and score(r.findings) == 75
    assert seen["model"] == "anthropic.claude-opus-5-5"
    assert seen["output_config"]["effort"] == "medium" and seen["output_config"]["format"]["type"] == "json_schema"


def test_aws_diagram_renders_png():
    from aws_diagram import render_png
    png = render_png(INV, {"sg-0web000000000002"})
    assert png[:8] == b"\x89PNG\r\n\x1a\n" and len(png) > 10_000
