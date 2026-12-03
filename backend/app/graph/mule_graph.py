"""Continuously updated sliding-window Mule & Campaign Graph (NetworkX).

Joins:
- Malware campaign artefacts (apk_sample, cert, c2_domain)
- Devices (device_token)
- Accounts / UPI VPAs (acct:<token>)
- Loan applicants / phone hashes (app:<token>)

Detects:
- Fund-flow cycles (mule rings of length 2..5)
- Rapid pass-through mule relays (fan-in + immediate fan-out)
- Star fan-in cash-out hubs (>= 3 distinct senders within window)
- Shared-device multi-account clusters (device -> >= 3 accounts)
- Malware-to-mule paths (malware campaign -> infected device -> victim acct -> mule payee)

Precomputes `mule_score` and `campaign_risk` back into the online Feature Store.
"""
from __future__ import annotations

import threading
import time
from collections import deque
from typing import Any
import networkx as nx
from ..config import settings
from ..streaming.feature_store import feature_store


class SlidingWindowMuleGraph:
    def __init__(self, window_sec: int | None = None):
        self._lock = threading.Lock()
        self.window_sec = window_sec or settings.graph_window_sec
        self._edges: deque[dict[str, Any]] = deque(maxlen=15000)
        self._nodes_meta: dict[str, dict[str, Any]] = {}
        self._cached_summary: dict[str, Any] = {"nodes": [], "links": [], "rings": [], "stats": {}}
        self._last_compute_ts: float = 0.0

    def _prune(self, now: float):
        cutoff = now - self.window_sec
        while self._edges and self._edges[0]["ts"] < cutoff:
            self._edges.popleft()

    def record_scan_link(
        self,
        device_token: str,
        apk_sha256: str,
        verdict: str,
        domains: list[str] | None = None,
        cert_sha256: str | None = None,
        campaign_label: str | None = None,
    ):
        now = time.time()
        dev_id = f"dev:{device_token}"
        smp_id = f"smp:{apk_sha256[:12]}"
        with self._lock:
            self._nodes_meta[dev_id] = {"type": "device", "label": f"dev:{device_token[:8]}", "risk": verdict}
            self._nodes_meta[smp_id] = {
                "type": "sample",
                "label": campaign_label or f"apk:{apk_sha256[:8]}",
                "verdict": verdict,
            }
            self._edges.append({"src": smp_id, "dst": dev_id, "rel": "installed_on", "amount": 0.0, "ts": now})
            if cert_sha256:
                c_id = f"cert:{cert_sha256[:12]}"
                self._nodes_meta[c_id] = {"type": "cert", "label": f"cert:{cert_sha256[:8]}"}
                self._edges.append({"src": c_id, "dst": smp_id, "rel": "signed_by", "amount": 0.0, "ts": now})
            for d in (domains or [])[:4]:
                d_id = f"dom:{d}"
                self._nodes_meta[d_id] = {"type": "domain", "label": d[:28]}
                self._edges.append({"src": smp_id, "dst": d_id, "rel": "c2_beacon", "amount": 0.0, "ts": now})

    def record_txn_edge(
        self,
        account_token: str,
        payee_token: str,
        device_token: str,
        amount: float,
        action: str = "allow",
    ):
        now = time.time()
        a_id = f"acct:{account_token}"
        p_id = f"acct:{payee_token}"
        d_id = f"dev:{device_token}"
        with self._lock:
            self._nodes_meta.setdefault(a_id, {"type": "account", "label": f"acct:{account_token[:8]}"})
            self._nodes_meta.setdefault(p_id, {"type": "account", "label": f"payee:{payee_token[:8]}"})
            self._nodes_meta.setdefault(d_id, {"type": "device", "label": f"dev:{device_token[:8]}"})
            self._edges.append({"src": d_id, "dst": a_id, "rel": "uses_device", "amount": 0.0, "ts": now})
            self._edges.append({"src": a_id, "dst": p_id, "rel": "upi_transfer", "amount": float(amount), "action": action, "ts": now})

    def record_loan_edge(self, applicant_token: str, device_token: str, bank_id: str = "nbfc"):
        now = time.time()
        app_id = f"app:{applicant_token}"
        d_id = f"dev:{device_token}"
        with self._lock:
            self._nodes_meta[app_id] = {"type": "applicant", "label": f"loan:{applicant_token[:8]}", "bank": bank_id}
            self._nodes_meta.setdefault(d_id, {"type": "device", "label": f"dev:{device_token[:8]}"})
            self._edges.append({"src": d_id, "dst": app_id, "rel": "loan_device", "amount": 0.0, "ts": now})

    def refresh(self, force: bool = False) -> dict[str, Any]:
        now = time.time()
        with self._lock:
            if not force and (now - self._last_compute_ts) < 0.25 and self._cached_summary["nodes"]:
                return self._cached_summary
            self._prune(now)
            g = nx.DiGraph()
            txn_graph = nx.DiGraph()

            for e in self._edges:
                s, t = e["src"], e["dst"]
                if s not in g:
                    g.add_node(s, **self._nodes_meta.get(s, {"type": "entity", "label": s[:16]}))
                if t not in g:
                    g.add_node(t, **self._nodes_meta.get(t, {"type": "entity", "label": t[:16]}))
                if g.has_edge(s, t):
                    g[s][t]["weight"] += 1
                    g[s][t]["amount"] += e.get("amount", 0.0)
                else:
                    g.add_edge(s, t, rel=e["rel"], weight=1, amount=e.get("amount", 0.0))

                if e["rel"] == "upi_transfer":
                    if txn_graph.has_edge(s, t):
                        txn_graph[s][t]["amount"] += e.get("amount", 0.0)
                        txn_graph[s][t]["count"] += 1
                    else:
                        txn_graph.add_edge(s, t, amount=e.get("amount", 0.0), count=1)

            rings: list[dict[str, Any]] = []
            ring_members: dict[str, str] = {}
            mule_scores: dict[str, float] = {}
            campaign_risks: dict[str, float] = {}

            # 1) Directed cycles in transaction graph (length 2..5)
            try:
                cycles = []
                for c in nx.simple_cycles(txn_graph):
                    if 2 <= len(c) <= 5:
                        cycles.append(c)
                    if len(cycles) >= 25:
                        break
                for idx, cyc in enumerate(cycles, 1):
                    rid = f"RING-CYC-{idx}"
                    total_amt = sum(txn_graph[cyc[i]][cyc[(i + 1) % len(cyc)]]["amount"] for i in range(len(cyc)))
                    rings.append({"ring_id": rid, "pattern": "fund_flow_cycle", "members": cyc, "size": len(cyc), "total_amount": round(total_amt, 2)})
                    for m in cyc:
                        ring_members[m] = rid
                        mule_scores[m] = max(mule_scores.get(m, 0.0), 85.0)
            except Exception:
                pass

            # 2) Fan-in cash-out hubs & rapid pass-through relays
            for node in txn_graph.nodes():
                in_deg = txn_graph.in_degree(node)
                out_deg = txn_graph.out_degree(node)
                in_amt = sum(d["amount"] for _, _, d in txn_graph.in_edges(node, data=True))
                out_amt = sum(d["amount"] for _, _, d in txn_graph.out_edges(node, data=True))
                if in_deg >= 3:
                    rid = ring_members.get(node) or f"RING-HUB-{node.split(':', 1)[1][:6]}"
                    score = min(98.0, 55.0 + in_deg * 10.0 + (15.0 if out_amt > 0.6 * max(in_amt, 1.0) else 0.0))
                    mule_scores[node] = max(mule_scores.get(node, 0.0), score)
                    if node not in ring_members:
                        ring_members[node] = rid
                        preds = list(txn_graph.predecessors(node))[:6]
                        rings.append({
                            "ring_id": rid,
                            "pattern": "fan_in_mule_hub",
                            "members": [node] + preds,
                            "size": 1 + len(preds),
                            "total_amount": round(in_amt, 2),
                        })
                elif in_deg >= 1 and out_deg >= 1 and in_amt > 0 and (out_amt / in_amt) >= 0.75:
                    mule_scores[node] = max(mule_scores.get(node, 0.0), 68.0)

            # 3) Shared-device multi-account clusters & malware-to-mule bridge
            undir = g.to_undirected()
            for node, data in g.nodes(data=True):
                if data.get("type") == "device":
                    accts = [nbr for nbr in g.successors(node) if nbr.startswith("acct:") or nbr.startswith("app:")]
                    if len(accts) >= 3:
                        rid = f"RING-DEV-{node.split(':', 1)[1][:6]}"
                        campaign_risks[node] = max(campaign_risks.get(node, 0.0), 75.0)
                        for a in accts:
                            mule_scores[a] = max(mule_scores.get(a, 0.0), 72.0)
                            ring_members.setdefault(a, rid)
                        rings.append({"ring_id": rid, "pattern": "shared_device_cluster", "members": [node] + accts[:8], "size": len(accts) + 1, "total_amount": 0.0})

            # Propagate malware campaign risk across connected component
            for comp in nx.connected_components(undir):
                mal_nodes = [n for n in comp if g.nodes[n].get("verdict") == "malicious" or g.nodes[n].get("risk") == "malicious"]
                if mal_nodes:
                    for n in comp:
                        campaign_risks[n] = max(campaign_risks.get(n, 0.0), 80.0)
                        if n.startswith("acct:") and txn_graph.in_degree(n) >= 1:
                            mule_scores[n] = max(mule_scores.get(n, 0.0), 78.0)

            # Push precomputed graph scores into online Feature Store
            updates: dict[str, dict[str, Any]] = {}
            for n in g.nodes():
                ms = round(mule_scores.get(n, 0.0), 1)
                cr = round(campaign_risks.get(n, 0.0), 1)
                rid = ring_members.get(n, "")
                if ms > 0 or cr > 0 or rid:
                    updates[n] = {"mule_score": ms, "campaign_risk": cr, "ring_id": rid}
            feature_store.update_graph_scores(updates)

            nodes_out = []
            for n, attrs in list(g.nodes(data=True))[:180]:
                nodes_out.append({
                    "id": n,
                    **attrs,
                    "mule_score": round(mule_scores.get(n, 0.0), 1),
                    "campaign_risk": round(campaign_risks.get(n, 0.0), 1),
                    "ring_id": ring_members.get(n, ""),
                })
            node_set = {n["id"] for n in nodes_out}
            links_out = [
                {"source": u, "target": v, "rel": d.get("rel"), "weight": d.get("weight", 1), "amount": round(d.get("amount", 0.0), 2)}
                for u, v, d in g.edges(data=True)
                if u in node_set and v in node_set
            ][:350]

            self._last_compute_ts = now
            self._cached_summary = {
                "window_sec": self.window_sec,
                "nodes": nodes_out,
                "links": links_out,
                "rings": rings[:20],
                "stats": {
                    "total_nodes": g.number_of_nodes(),
                    "total_edges": g.number_of_edges(),
                    "active_rings": len(rings),
                    "high_risk_mules": sum(1 for v in mule_scores.values() if v >= 70.0),
                },
            }
            return self._cached_summary

    def reset(self):
        with self._lock:
            self._edges.clear()
            self._nodes_meta.clear()
            self._cached_summary = {"nodes": [], "links": [], "rings": [], "stats": {}}
            self._last_compute_ts = 0.0


mule_graph = SlidingWindowMuleGraph()
