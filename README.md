# 🩻 Cloud X-Ray: one AWS tag → live architecture diagram + attack path + security review

## What it does and the problem it solves
Security reviews before launch are slow: someone hand-draws the architecture, then clicks through
the console checking WAF, TLS, open ports and public buckets. Cloud X-Ray does both in one click.
You give it a tag (`app=pet-adopt`). It inventories every tagged resource with read-only boto3 calls,
and Claude on Amazon Bedrock returns:

- an **AWS-icon architecture diagram** drawn in code from the inventory (`diagrams` + Graphviz), with risky resources in red and exposure paths dashed
- an **attack-view diagram** (Mermaid) drawn by Claude, showing how traffic and an attacker move through the app
- the **most likely attack path** (e.g. `Internet -> CloudFront (allow-all) -> public ALB -> EC2 with IMDSv1`)
- **findings ranked by severity** with evidence and a concrete fix
- a **Markdown report** that renders on GitHub (diagram included), ready to paste into a PR or ticket

## Screenshots
![Overview: score, summary, attack path](screenshots/1-overview.png)
![AWS-icon view (drawn in code) next to Claude's attack view](screenshots/2-architecture.png)
![Findings with grounding check](screenshots/3-findings.png)
![Markdown report](screenshots/4-report.png)

## How it's built
- **Amazon Bedrock**: Claude Opus 5.5 (`anthropic.claude-opus-5-5`), called through the Bedrock
  Mantle endpoint with the Anthropic Python SDK (`AnthropicBedrockMantle`, SigV4 auth).
- **Structured outputs**: the response is constrained to a Pydantic schema (`messages.parse`), so the
  UI never has to scrape JSON out of prose.
- **Grounding check**: every finding must name a resource ID that exists in the inventory; the UI marks
  each one ✅ grounded or ⚠️ not found. The score is computed deterministically from severities
  (critical −25, high −15, medium −5, low −1; pass ≥ 70), not by the model.
- **boto3** (read-only): Resource Groups Tagging API, EC2, ELBv2, WAFv2, S3, CloudFront.
- **diagrams** (open-source, Graphviz) for the AWS-icon view; needs `brew install graphviz` / `apt install graphviz`
- **Streamlit** UI; Mermaid renders client-side with `securityLevel: strict`.

```
tag ──► collector.py (boto3, read-only) ──► inventory JSON ──► analyzer.py (Claude on Bedrock,
        structured output) ──► diagram + findings ──► grounding check + score ──► app.py / report.md
```

## Run it
```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
export AWS_PROFILE=<your-profile> AWS_REGION=us-east-1   # Bedrock access to Claude Opus 5.5 required
.venv/bin/streamlit run app.py
```
"Sample app" mode needs only Bedrock access; "Live scan" also needs read-only access to the services above.

## What I learned / what's next
- Splitting the job worked best: deterministic code collects facts and scores, while the model does the
  parts that need judgment (drawing the topology, chaining misconfigs into an attack path, writing fixes).
- Next: run it in CI on every Terraform apply and comment the diagram + diff of findings on the PR.
