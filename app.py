import json
import os
from pathlib import Path

import streamlit as st
import streamlit.components.v1 as components

from aws_diagram import render_png
from analyzer import MODEL, PASS_THRESHOLD, analyze, score, to_markdown
from collector import collect_inventory, redact_account_ids, resource_count, resource_ids

st.set_page_config(page_title="Cloud X-Ray", page_icon="🩻", layout="wide")
SEV_ICON = {"critical": "🟥", "high": "🟧", "medium": "🟨", "low": "⬜"}


def render_mermaid(code: str, height: int = 560):
    components.html(
        f"""
<div id="out" style="font-family:sans-serif"></div>
<script type="module">
import mermaid from "https://cdn.jsdelivr.net/npm/mermaid@11.4.1/dist/mermaid.esm.min.mjs";
mermaid.initialize({{ startOnLoad: false, securityLevel: "strict", theme: "default" }});
const code = {json.dumps(code)};
try {{
  const {{ svg }} = await mermaid.render("d", code);
  document.getElementById("out").innerHTML = svg;
}} catch (e) {{
  document.getElementById("out").innerText = "Diagram failed to render: " + e.message;
}}
</script>""",
        height=height,
        scrolling=True,
    )


st.title("🩻 Cloud X-Ray")
st.caption(f"X-ray your AWS app: one tag in → live architecture diagram + attack path + security review out. "
           f"Claude (`{MODEL}`) on Amazon Bedrock.")

with st.sidebar:
    source = st.radio("Source", ["Sample app (offline inventory)", "Live scan of my AWS account"])
    live = source.startswith("Live")
    tag_key = st.text_input("Tag key", "app", disabled=not live)
    tag_value = st.text_input("Tag value", "xray-demo", disabled=not live)
    region = st.text_input("AWS region", os.environ.get("AWS_REGION", "us-east-1"))
    profile = st.text_input("AWS profile", "", placeholder="default: $AWS_PROFILE",
                            help="Leave blank to use AWS_PROFILE / the default credential chain.")
    effort = st.select_slider("Model effort", ["low", "medium", "high"], value="medium")
    redact = st.checkbox("Redact account IDs", value=True)
    go = st.button("Scan & review", type="primary", use_container_width=True)

if go:
    with st.status("Working…", expanded=True) as status:
        if live:
            st.write(f"Collecting resources tagged `{tag_key}={tag_value}` in {region}…")
            inventory = collect_inventory(tag_key, tag_value, region, profile or None)
        else:
            st.write("Loading sample inventory…")
            inventory = json.loads(Path(__file__).with_name("sample_inventory.json").read_text())
        if redact:
            inventory = redact_account_ids(inventory)
        st.write(f"Found {resource_count(inventory)} resources. Asking Claude on Bedrock for a review…")
        try:
            report, meta = analyze(inventory, region, profile or None, effort)
        except Exception as e:  # surface any SDK/auth error in the UI
            status.update(label="Failed", state="error")
            st.error(f"{type(e).__name__}: {e}")
            st.stop()
        status.update(label=f"Done in {meta['seconds']}s", state="complete", expanded=False)
    st.session_state.update(inventory=inventory, report=report, meta=meta)

if "report" not in st.session_state:
    st.info("Pick a source in the sidebar and press **Scan & review**.")
    st.stop()

inventory, report, meta = st.session_state.inventory, st.session_state.report, st.session_state.meta
known = resource_ids(inventory)
grounded = {f.resource_id: any(f.resource_id == k or f.resource_id in k for k in known) for f in report.findings}
s = score(report.findings)
counts = {sev: sum(f.severity == sev for f in report.findings) for sev in SEV_ICON}

c = st.columns(6)
c[0].metric("Score", f"{s}/100", "PASS" if s >= PASS_THRESHOLD else "FAIL",
            delta_color="normal" if s >= PASS_THRESHOLD else "inverse")
c[1].metric("Resources", resource_count(inventory))
for i, sev in enumerate(["critical", "high", "medium", "low"]):
    c[i + 2].metric(f"{SEV_ICON[sev]} {sev.title()}", counts[sev])

st.markdown(f"**{report.app_summary}**")
st.warning(f"**Most likely attack path:** {report.attack_path}")

tab_d, tab_f, tab_r, tab_i = st.tabs(["Architecture", "Findings", "Report", "Inventory"])
with tab_d:
    risky = {f.resource_id for f in report.findings if f.severity in ("critical", "high")}
    left, right = st.columns([1.1, 1])
    with left:
        st.subheader("AWS view")
        st.caption("Drawn in code from the scanned inventory (deterministic). ⚠ red = critical/high finding; "
                   "dashed red = exposure path.")
        try:
            st.image(render_png(inventory, risky), use_container_width=True)
        except Exception as e:  # Graphviz missing, etc.
            st.error(f"AWS diagram failed: {e}")
    with right:
        st.subheader("Attack view")
        st.caption("Drawn by Claude on Bedrock from the same inventory.")
        render_mermaid(report.mermaid_diagram)
    with st.expander("Mermaid source"):
        st.code(report.mermaid_diagram, language="text")
with tab_f:
    for n, f in enumerate(report.findings):
        badge = "✅ grounded" if grounded[f.resource_id] else "⚠️ resource not in inventory"
        with st.expander(f"{SEV_ICON[f.severity]} **{f.severity.upper()}** · `{f.resource_id}` · {f.title}  ({badge})", expanded=n < 3):
            st.markdown(f"**Evidence:** {f.evidence}\n\n**Fix:** {f.remediation}")
    st.success("**Already good:**\n\n" + "\n".join(f"- {g}" for g in report.whats_good))
with tab_r:
    md = to_markdown(inventory, report, grounded)
    st.download_button("Download report (Markdown)", md, file_name="cloud-xray-report.md")
    st.markdown(md)
with tab_i:
    st.json(inventory, expanded=False)

st.caption(f"{meta['model']} · {meta['seconds']}s · {meta['input_tokens']} in / {meta['output_tokens']} out tokens · "
           f"{sum(grounded.values())}/{len(grounded)} findings grounded in inventory")
