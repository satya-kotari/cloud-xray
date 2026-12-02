"""Render the inventory as an AWS-icon architecture diagram (deterministic: no model involved).

Uses the open-source `diagrams` library (Graphviz under the hood). Resources with a
critical/high finding are labelled with a warning and drawn in red.
"""

from __future__ import annotations

import tempfile
from pathlib import Path

from diagrams import Cluster, Diagram, Edge
from diagrams.aws.compute import EC2
from diagrams.aws.network import CloudFront, ElbApplicationLoadBalancer
from diagrams.aws.security import WAF
from diagrams.aws.storage import SimpleStorageServiceS3
from diagrams.onprem.network import Internet

RED = "#d93025"


def _open_ports(sg_by_id: dict, sg_ids: list[str]) -> list[str]:
    ports = []
    for sid in sg_ids:
        for rule in sg_by_id.get(sid, {}).get("ingress", []):
            if any(s in ("0.0.0.0/0", "::/0") for s in rule["sources"]):
                fp, tp = rule.get("from_port"), rule.get("to_port")
                ports.append("all" if fp is None else str(fp) if fp == tp else f"{fp}-{tp}")
    return sorted(set(ports), key=lambda p: (len(p), p))


def render_png(inventory: dict, risky_ids: set[str] | None = None) -> bytes:
    risky_ids = risky_ids or set()
    res = inventory["resources"]
    sg_by_id = {sg["id"]: sg for sg in res.get("security_groups", [])}

    def attrs(*ids: str) -> dict:
        return {"fontcolor": RED, "fontname": "Helvetica-Bold"} if risky_ids & set(ids) else {}

    def label(kind: str, name: str, *ids: str, extra: str = "") -> str:
        warn = "⚠ " if risky_ids & set(ids or (name,)) else ""
        return f"{warn}{kind}\n{name}" + (f"\n{extra}" if extra else "")

    out_dir = Path(tempfile.mkdtemp(prefix="xray-"))
    # Left-to-right (wider, fits 16:9) with generous spacing so labels under icons do not collide; white background so the
    # PNG reads the same when pasted into tickets or dark-mode viewers.
    graph_attr = {"pad": "0.5", "nodesep": "1.0", "ranksep": "1.3", "fontsize": "15", "bgcolor": "white"}
    with Diagram(inventory["app"]["tag"], filename=str(out_dir / "arch"), outformat="png", show=False,
                 direction="LR", graph_attr=graph_attr):
        internet = Internet("Internet")
        nodes: dict[str, object] = {}

        buckets = {b["name"]: b for b in res.get("s3_buckets", [])}
        for b in buckets.values():
            extra = "PUBLIC" if b.get("policy_is_public") else ""
            nodes[b["name"]] = SimpleStorageServiceS3(label("S3", b["name"], extra=extra), **attrs(b["name"]))

        vpcs: dict[str, list] = {}
        for lb in res.get("load_balancers", []):
            vpcs.setdefault(lb.get("vpc_id") or "no-vpc", []).append(("lb", lb))
        for i in res.get("ec2_instances", []):
            vpcs.setdefault(i.get("vpc_id") or "no-vpc", []).append(("ec2", i))

        for vpc_id, members in vpcs.items():
            with Cluster(f"VPC {vpc_id}", graph_attr={"bgcolor": "#e8f4fc", "fontsize": "15", "pencolor": "#9cc3dd"}):
                for kind, r in members:
                    if kind == "lb":
                        ls = ", ".join(f"{li['protocol']}:{li['port']}" for li in r.get("listeners", []))
                        nodes[r["name"]] = ElbApplicationLoadBalancer(
                            label("ALB", r["name"], r["name"], r.get("arn", ""), *r.get("security_groups", []), extra=ls),
                            **attrs(r["name"], r.get("arn", ""), *r.get("security_groups", [])))
                    else:
                        extra = []
                        if r.get("public_ip"):
                            extra.append(f"public {r['public_ip']}")
                        if r.get("imds_http_tokens") == "optional":
                            extra.append("IMDSv1")
                        ids = (r["id"], *r.get("security_groups", []))
                        nodes[r["id"]] = EC2(label("EC2", r.get("name") or r["id"], *ids, extra=", ".join(extra)),
                                             **attrs(*ids))

        fronted = set()
        for d in res.get("cloudfront_distributions", []):
            extra = f"{d.get('viewer_protocol_policy')}, {d.get('minimum_tls')}"
            cf = CloudFront(label("CloudFront", d["id"], d["id"], extra=extra), **attrs(d["id"]))
            if d.get("web_acl_id"):
                internet >> Edge(label="HTTPS") >> WAF("WAF") >> cf
            else:
                internet >> Edge(label="HTTP/HTTPS", color=RED if risky_ids & {d["id"]} else "black") >> cf
            for o in d.get("origins", []):
                for lb in res.get("load_balancers", []):
                    if o["domain_name"] == lb.get("dns_name"):
                        cf >> Edge(label="origin") >> nodes[lb["name"]]
                        fronted.add(lb["name"])
                for bname in buckets:
                    if o["domain_name"].startswith(bname + "."):
                        cf >> Edge(label="OAC" if o.get("origin_access_control") else "origin") >> nodes[bname]
                        fronted.add(bname)

        for lb in res.get("load_balancers", []):
            if lb.get("scheme") == "internet-facing":
                ports = _open_ports(sg_by_id, lb.get("security_groups", [])) or ["listeners"]
                bypass = " (bypasses CloudFront)" if lb["name"] in fronted else ""
                internet >> Edge(label=f"{'/'.join(ports)}{bypass}", color=RED if bypass else "black",
                                 style="dashed" if bypass else "solid") >> nodes[lb["name"]]
            for tg in lb.get("target_groups", []):
                for t in tg.get("targets", []):
                    if t in nodes:
                        nodes[lb["name"]] >> Edge(label=f"{tg.get('protocol')}:{tg.get('port')}") >> nodes[t]

        for i in res.get("ec2_instances", []):
            ports = _open_ports(sg_by_id, i.get("security_groups", []))
            if i.get("public_ip") and ports:
                internet >> Edge(label=f"direct {'/'.join(ports)}", color=RED, style="dashed") >> nodes[i["id"]]

        for b in buckets.values():
            if b.get("policy_is_public"):
                internet >> Edge(label="public read", color=RED, style="dashed") >> nodes[b["name"]]

    return (out_dir / "arch.png").read_bytes()
