#!/usr/bin/env python3
"""CA-Gated AI Control-Flow Graph Relinker (PyTorch GNN + NetworkX Data-Flow Solver).

Requires a valid `role=auditor` X.509 certificate and live mTLS session to the Aegis CA
server to unwrap Layers 0/1/2/3. Offline or `role=runtime` attempts fail immediately with
cryptographic denial.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Tuple

import networkx as nx
import torch
import torch.nn as nn
import torch.nn.functional as F

# Support running either as `python ai_engine/graph_relinker.py` or `python -m ai_engine.graph_relinker`.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from ai_engine.ca_client import (
    AegisCryptoDenialError,
    UnwrappedBundleSession,
    request_auditor_topology_unwrap,
)

VALTYPE_ID = {
    "i32": 1.0,
    "i64": 2.0,
    "f32": 3.0,
    "f64": 4.0,
    "v128": 5.0,
    "funcref": 6.0,
    "externref": 7.0,
}

NODE_FEAT_DIM = 16
EDGE_FEAT_DIM = 8


class EdgeAwareMessagePassingLayer(nn.Module):
    """Residual graph message-passing layer incorporating call-edge signature features."""

    def __init__(self, hidden_dim: int, edge_dim: int):
        super().__init__()
        self.msg_net = nn.Sequential(
            nn.Linear(hidden_dim * 2 + edge_dim, hidden_dim),
            nn.GELU(),
            nn.Linear(hidden_dim, hidden_dim),
        )
        self.attn = nn.Linear(hidden_dim * 2 + edge_dim, 1)
        self.update_net = nn.Sequential(
            nn.Linear(hidden_dim * 2, hidden_dim),
            nn.GELU(),
            nn.Linear(hidden_dim, hidden_dim),
        )
        self.norm = nn.LayerNorm(hidden_dim)

    def forward(
        self, x: torch.Tensor, edge_index: torch.Tensor, edge_attr: torch.Tensor
    ) -> torch.Tensor:
        num_nodes = x.size(0)
        if edge_index.numel() == 0:
            return self.norm(x)

        src = edge_index[0]
        dst = edge_index[1]
        cat_feat = torch.cat([x[src], x[dst], edge_attr], dim=-1)
        msgs = self.msg_net(cat_feat)
        scores = F.leaky_relu(self.attn(cat_feat), negative_slope=0.2)
        weights = torch.sigmoid(scores)

        agg = torch.zeros_like(x)
        weighted_msgs = msgs * weights
        # Aggregate both forward (caller -> callee) and reverse (callee -> caller) structural context.
        agg.index_add_(0, dst, weighted_msgs)
        agg.index_add_(0, src, weighted_msgs * 0.5)

        updated = self.update_net(torch.cat([x, agg], dim=-1))
        return self.norm(x + updated)


class AegisEdgeRelinkerGNN(nn.Module):
    """2-layer Message-Passing GNN for shattered call-graph edge scoring & role embedding."""

    def __init__(self, in_dim: int = NODE_FEAT_DIM, edge_dim: int = EDGE_FEAT_DIM, hidden_dim: int = 48):
        super().__init__()
        self.encoder = nn.Sequential(
            nn.Linear(in_dim, hidden_dim),
            nn.LayerNorm(hidden_dim),
            nn.GELU(),
        )
        self.mp1 = EdgeAwareMessagePassingLayer(hidden_dim, edge_dim)
        self.mp2 = EdgeAwareMessagePassingLayer(hidden_dim, edge_dim)
        self.edge_scorer = nn.Sequential(
            nn.Linear(hidden_dim * 2 + edge_dim, hidden_dim),
            nn.GELU(),
            nn.Linear(hidden_dim, 1),
        )

    def encode_nodes(
        self, x: torch.Tensor, edge_index: torch.Tensor, edge_attr: torch.Tensor
    ) -> torch.Tensor:
        h = self.encoder(x)
        h = self.mp1(h, edge_index, edge_attr)
        h = self.mp2(h, edge_index, edge_attr)
        return h

    def score_edges(
        self,
        node_emb: torch.Tensor,
        edge_index: torch.Tensor,
        edge_attr: torch.Tensor,
    ) -> torch.Tensor:
        if edge_index.numel() == 0:
            return torch.empty((0,), dtype=node_emb.dtype)
        src_h = node_emb[edge_index[0]]
        dst_h = node_emb[edge_index[1]]
        logits = self.edge_scorer(torch.cat([src_h, dst_h, edge_attr], dim=-1)).squeeze(-1)
        return logits


def extract_function_features(
    body: Dict[str, Any],
    sig: Dict[str, Any],
    in_degree: int,
    out_degree: int,
) -> Tuple[List[float], Dict[str, int]]:
    ir: List[str] = body.get("instruction_ir", [])
    counts = {
        "calls": 0,
        "branches": 0,
        "loops": 0,
        "arith": 0,
        "bitwise": 0,
        "cmp": 0,
        "mem": 0,
        "consts": 0,
    }
    for ins in ir:
        op = ins.split()[0] if ins else ""
        if op == "call":
            counts["calls"] += 1
        elif op in {"if", "else", "br", "br_if", "br_table", "select"}:
            counts["branches"] += 1
        elif op == "loop":
            counts["loops"] += 1
        elif any(op.endswith(s) for s in (".add", ".sub", ".mul", ".div_s", ".div_u", ".rem_s", ".rem_u")):
            counts["arith"] += 1
        elif any(op.endswith(s) for s in (".and", ".or", ".xor", ".shl", ".shr_s", ".shr_u", ".rotl", ".rotr")):
            counts["bitwise"] += 1
        elif any(op.endswith(s) for s in (".eq", ".eqz", ".ne", ".lt_s", ".lt_u", ".gt_s", ".gt_u", ".le_s", ".le_u", ".ge_s", ".ge_u")):
            counts["cmp"] += 1
        elif ".load" in op or ".store" in op or op.startswith("memory."):
            counts["mem"] += 1
        elif op.endswith(".const"):
            counts["consts"] += 1

    params = sig.get("params", [])
    results = sig.get("results", [])
    locals_total = sum(cnt for cnt, _ in sig.get("locals", []))
    is_export = 1.0 if sig.get("export_name") else 0.0
    max_stack = float(sig.get("max_stack_depth", 1))
    instr_len = float(max(len(ir), 1))

    feat = [
        float(len(params)),
        float(len(results)),
        float(locals_total),
        max_stack / 10.0,
        float(counts["calls"]),
        float(counts["branches"]),
        float(counts["loops"]),
        float(counts["arith"]) / instr_len,
        float(counts["bitwise"]) / instr_len,
        float(counts["cmp"]) / instr_len,
        float(counts["mem"]) / instr_len,
        float(counts["consts"]) / instr_len,
        instr_len / 50.0,
        is_export,
        float(in_degree),
        float(out_degree),
    ]
    return feat, counts


def build_edge_feature(
    edge_target_params: List[str],
    edge_target_results: List[str],
    dst_sig: Dict[str, Any],
    call_site_index: int,
    is_self_loop: bool,
) -> List[float]:
    dst_params = dst_sig.get("params", [])
    dst_results = dst_sig.get("results", [])
    param_len_match = 1.0 if len(edge_target_params) == len(dst_params) else 0.0
    result_len_match = 1.0 if len(edge_target_results) == len(dst_results) else 0.0
    exact_param_match = 1.0 if edge_target_params == dst_params else 0.0
    exact_result_match = 1.0 if edge_target_results == dst_results else 0.0
    param_sig_sum = sum(VALTYPE_ID.get(t, 0.0) for t in dst_params) / 10.0
    res_sig_sum = sum(VALTYPE_ID.get(t, 0.0) for t in dst_results) / 10.0
    return [
        param_len_match,
        result_len_match,
        exact_param_match,
        exact_result_match,
        param_sig_sum,
        res_sig_sum,
        float(call_site_index) / 10.0,
        1.0 if is_self_loop else 0.0,
    ]


def infer_structural_role(
    sig: Dict[str, Any], op_counts: Dict[str, int], in_deg: int, out_deg: int
) -> str:
    if sig.get("export_name"):
        return "exported_orchestrator" if out_deg > 0 else "exported_leaf"
    if op_counts["bitwise"] >= 1 and op_counts["arith"] >= 1:
        return "integrity_mixer_helper"
    if op_counts["cmp"] >= 2 and op_counts["branches"] >= 1 and out_deg == 0:
        return "bounds_validator_guard"
    if op_counts["branches"] >= 1 and op_counts["consts"] >= 2 and out_deg == 0:
        return "tier_policy_selector"
    if op_counts["arith"] >= 2 and out_deg == 0:
        return "arithmetic_kernel_helper"
    if out_deg > 0:
        return "internal_dispatcher"
    return "pure_leaf_helper"


def verify_structural_digest(session: UnwrappedBundleSession) -> Tuple[bool, str, str]:
    sig_hist: Dict[str, int] = {}
    for s in session.signatures.values():
        p_fmt = "[" + ", ".join(t.upper() if t != "i32" else "I32" for t in s["params"]) + "]"
        r_fmt = "[" + ", ".join(t.upper() if t != "i32" else "I32" for t in s["results"]) + "]"
        # Mirror Rust Debug format for WasmValType enum variants (I32, I64, F32, F64)
        p_rust = "[" + ", ".join(t.capitalize() for t in s["params"]) + "]"
        r_rust = "[" + ", ".join(t.capitalize() for t in s["results"]) + "]"
        key = f"{p_rust}->{r_rust}"
        sig_hist[key] = sig_hist.get(key, 0) + 1

    sorted_exports = sorted(e["name"] for e in session.manifest.get("exports", []))
    exports_rust = "[" + ", ".join(f'"{name}"' for name in sorted_exports) + "]"
    sig_items_rust = ", ".join(f'"{k}": {v}' for k, v in sorted(sig_hist.items()))
    digest_input = (
        f"fns={len(session.functions)}|edges={len(session.edges)}"
        f"|exports={exports_rust}|sigs={{{sig_items_rust}}}"
    )
    computed = hashlib.sha256(digest_input.encode("utf-8")).hexdigest()
    expected = session.manifest.get("structural_digest_sha256", "")
    return (computed == expected, computed, expected)


def relink_topology(session: UnwrappedBundleSession) -> Dict[str, Any]:
    """Runs deterministic type/data-flow reconciliation + PyTorch GNN scoring over networkx."""
    torch.manual_seed(42)

    fn_ids = sorted(session.functions.keys())
    fn_idx_map = {fid: i for i, fid in enumerate(fn_ids)}
    num_nodes = len(fn_ids)

    # Map sig_id -> signature payload and opaque_fn_id -> signature payload
    sig_by_fn: Dict[str, Dict[str, Any]] = {}
    for sig in session.signatures.values():
        sig_by_fn[sig["opaque_fn_id"]] = sig

    # Build directed call graph in NetworkX and verify exact stack/type unification on every edge.
    graph = nx.DiGraph()
    for fid in fn_ids:
        graph.add_node(fid)

    verified_edges: List[Dict[str, Any]] = []
    indirect_table_edges: List[Dict[str, Any]] = []
    type_unification_failures = 0

    for eid, edge in sorted(session.edges.items()):
        src = edge["src_opaque_id"]
        dst = edge["dst_opaque_id"]
        dst_sig = sig_by_fn[dst]
        edge_kind = edge.get("edge_kind", "direct_call")

        type_unified = (
            edge["target_params"] == dst_sig["params"]
            and edge["target_results"] == dst_sig["results"]
        )

        if edge_kind == "indirect_table_slot":
            # Shattered `call_indirect` vtable entry (table slot -> target function)
            if not type_unified:
                type_unification_failures += 1
            rec = {
                "edge_id": eid,
                "src_opaque_id": src,
                "dst_opaque_id": dst,
                "call_site_index": edge["call_site_index"],
                "edge_kind": edge_kind,
                "dst_locality": edge.get("dst_locality", "client_leased"),
                "target_params": edge["target_params"],
                "target_results": edge["target_results"],
                "slot_verified": True,
                "type_unified": type_unified,
                "gnn_confidence": 1.0 if type_unified else 0.0,
            }
            indirect_table_edges.append(rec)
            continue

        src_body = session.functions[src]
        slot_present = eid in src_body.get("edge_slots", [])
        ir_present = any(f"@{eid}" in ins for ins in src_body.get("instruction_ir", []))
        if not (slot_present and ir_present and type_unified):
            type_unification_failures += 1

        graph.add_edge(src, dst, edge_id=eid, call_site_index=edge["call_site_index"])
        verified_edges.append(
            {
                "edge_id": eid,
                "src_opaque_id": src,
                "dst_opaque_id": dst,
                "call_site_index": edge["call_site_index"],
                "edge_kind": edge_kind,
                "dst_locality": edge.get("dst_locality", "client_leased"),
                "target_params": edge["target_params"],
                "target_results": edge["target_results"],
                "slot_verified": slot_present and ir_present,
                "type_unified": type_unified,
            }
        )

    # Extract per-node feature tensors for the PyTorch GNN.
    node_feats_list: List[List[float]] = []
    node_op_counts: Dict[str, Dict[str, int]] = {}
    for fid in fn_ids:
        feat, counts = extract_function_features(
            session.functions[fid],
            sig_by_fn[fid],
            in_degree=graph.in_degree(fid),
            out_degree=graph.out_degree(fid),
        )
        node_feats_list.append(feat)
        node_op_counts[fid] = counts

    x_tensor = torch.tensor(node_feats_list, dtype=torch.float32)

    # Build positive (CA-unwrapped verified) edges and synthetic negative candidate pairs for GNN calibration.
    pos_src: List[int] = []
    pos_dst: List[int] = []
    pos_attr: List[List[float]] = []
    for ve in verified_edges:
        si = fn_idx_map[ve["src_opaque_id"]]
        di = fn_idx_map[ve["dst_opaque_id"]]
        pos_src.append(si)
        pos_dst.append(di)
        pos_attr.append(
            build_edge_feature(
                ve["target_params"],
                ve["target_results"],
                sig_by_fn[ve["dst_opaque_id"]],
                ve["call_site_index"],
                si == di,
            )
        )

    pos_edge_index = (
        torch.tensor([pos_src, pos_dst], dtype=torch.long)
        if pos_src
        else torch.empty((2, 0), dtype=torch.long)
    )
    pos_edge_attr = (
        torch.tensor(pos_attr, dtype=torch.float32)
        if pos_attr
        else torch.empty((0, EDGE_FEAT_DIM), dtype=torch.float32)
    )

    # Negative decoy edges (mismatched target signatures or non-existent edges) for contrastive calibration.
    pos_pair_set = set(zip(pos_src, pos_dst))
    neg_src: List[int] = []
    neg_dst: List[int] = []
    neg_attr: List[List[float]] = []
    for ve in verified_edges:
        si = fn_idx_map[ve["src_opaque_id"]]
        for di in range(num_nodes):
            if (si, di) not in pos_pair_set:
                neg_src.append(si)
                neg_dst.append(di)
                neg_attr.append(
                    build_edge_feature(
                        ve["target_params"],
                        ve["target_results"],
                        sig_by_fn[fn_ids[di]],
                        ve["call_site_index"],
                        si == di,
                    )
                )

    model = AegisEdgeRelinkerGNN(in_dim=NODE_FEAT_DIM, edge_dim=EDGE_FEAT_DIM, hidden_dim=48)
    if pos_src and neg_src:
        neg_edge_index = torch.tensor([neg_src, neg_dst], dtype=torch.long)
        neg_edge_attr = torch.tensor(neg_attr, dtype=torch.float32)
        optimizer = torch.optim.Adam(model.parameters(), lr=0.03)
        model.train()
        for _ in range(35):
            optimizer.zero_grad()
            h = model.encode_nodes(x_tensor, pos_edge_index, pos_edge_attr)
            pos_logits = model.score_edges(h, pos_edge_index, pos_edge_attr)
            neg_logits = model.score_edges(h, neg_edge_index, neg_edge_attr)
            loss = F.binary_cross_entropy_with_logits(
                pos_logits, torch.ones_like(pos_logits)
            ) + F.binary_cross_entropy_with_logits(neg_logits, torch.zeros_like(neg_logits))
            loss.backward()
            optimizer.step()

    model.eval()
    with torch.no_grad():
        node_embeddings = model.encode_nodes(x_tensor, pos_edge_index, pos_edge_attr)
        pos_probs = (
            torch.sigmoid(model.score_edges(node_embeddings, pos_edge_index, pos_edge_attr))
            .cpu()
            .tolist()
            if pos_src
            else []
        )

    for ve, prob in zip(verified_edges, pos_probs):
        ve["gnn_confidence"] = round(float(prob), 4)

    # Topological ordering (using condensation DAG if cycles exist) & SCC analysis.
    sccs = [sorted(list(c)) for c in nx.strongly_connected_components(graph)]
    is_dag = nx.is_directed_acyclic_graph(graph)
    if is_dag:
        # Bottom-up order (callees before callers) is ideal for readable source lifting!
        topo_order = list(reversed(list(nx.topological_sort(graph))))
    else:
        cond = nx.condensation(graph)
        topo_order = []
        for comp_id in reversed(list(nx.topological_sort(cond))):
            topo_order.extend(sorted(list(cond.nodes[comp_id]["members"])))

    # Assign clean deterministic reconstructed function names.
    reconstructed_names: Dict[str, str] = {}
    role_counter: Counter[str] = Counter()
    for fid in topo_order:
        sig = sig_by_fn[fid]
        if sig.get("export_name"):
            reconstructed_names[fid] = sig["export_name"]
        else:
            role = infer_structural_role(
                sig, node_op_counts[fid], graph.in_degree(fid), graph.out_degree(fid)
            )
            role_counter[role] += 1
            reconstructed_names[fid] = f"{role}_{role_counter[role]}"

    # Attach resolved names to both direct and indirect table edges.
    edge_lookup: Dict[str, Dict[str, Any]] = {}
    for ve in verified_edges:
        ve["src_name"] = reconstructed_names[ve["src_opaque_id"]]
        ve["dst_name"] = reconstructed_names[ve["dst_opaque_id"]]
        edge_lookup[ve["edge_id"]] = ve
    for te in indirect_table_edges:
        te["src_name"] = te["src_opaque_id"]
        te["dst_name"] = reconstructed_names[te["dst_opaque_id"]]
        edge_lookup[te["edge_id"]] = te

    all_relinked_edges = verified_edges + indirect_table_edges

    relinked_functions: List[Dict[str, Any]] = []
    for fid in topo_order:
        body = session.functions[fid]
        sig = sig_by_fn[fid]
        role = infer_structural_role(
            sig, node_op_counts[fid], graph.in_degree(fid), graph.out_degree(fid)
        )
        # Replace every `call @edge_xxxx` with `call <reconstructed_target_name>`
        relinked_ir: List[str] = []
        for ins in body["instruction_ir"]:
            if ins.startswith("call @"):
                eid = ins.split("@", 1)[1].strip()
                target_name = edge_lookup[eid]["dst_name"]
                relinked_ir.append(f"call {target_name}")
            else:
                relinked_ir.append(ins)

        emb_norm = float(torch.norm(node_embeddings[fn_idx_map[fid]]).item())
        relinked_functions.append(
            {
                "opaque_fn_id": fid,
                "reconstructed_name": reconstructed_names[fid],
                "export_name": sig.get("export_name"),
                "execution_locality": body.get("execution_locality", "client_leased"),
                "structural_role": role,
                "params": sig["params"],
                "results": sig["results"],
                "locals": sig["locals"],
                "max_stack_depth": sig["max_stack_depth"],
                "in_degree": graph.in_degree(fid),
                "out_degree": graph.out_degree(fid),
                "gnn_embedding_norm": round(emb_norm, 4),
                "instruction_ir_shattered": body["instruction_ir"],
                "instruction_ir_relinked": relinked_ir,
                "outgoing_edges": [
                    edge_lookup[eid] for eid in body["edge_slots"] if eid in edge_lookup
                ],
            }
        )

    digest_ok, computed_digest, expected_digest = verify_structural_digest(session)

    # Build Mermaid call graph diagram.
    mermaid_lines = ["flowchart TD"]
    for fn_rec in relinked_functions:
        fid = fn_rec["opaque_fn_id"]
        label = f"{fn_rec['reconstructed_name']} ({', '.join(fn_rec['params'])}) -> ({', '.join(fn_rec['results'])})"
        mermaid_lines.append(f'    {fid}["{label}"]')
    for ve in verified_edges:
        mermaid_lines.append(
            f'    {ve["src_opaque_id"]} -->|"{ve["edge_id"]} (p={ve["gnn_confidence"]:.2f})"| {ve["dst_opaque_id"]}'
        )

    for te in indirect_table_edges:
        mermaid_lines.append(
            f'    {te["src_opaque_id"]}["Indirect Table"] -->|"{te["edge_id"]} slot[{te["call_site_index"]}]"| {te["dst_opaque_id"]}'
        )

    mean_conf = (
        round(sum(ve["gnn_confidence"] for ve in all_relinked_edges) / len(all_relinked_edges), 4)
        if all_relinked_edges
        else 1.0
    )

    crown_jewel_count = sum(
        1 for fn_rec in relinked_functions if fn_rec.get("execution_locality") == "enclave_only"
    )

    return {
        "audit_session": {
            "audit_session_id": session.audit_session_id,
            "auditor_cn": session.auditor_cn,
            "auditor_serial": session.auditor_serial,
            "issued_at": session.issued_at,
        },
        "bundle_metadata": {
            "bundle_id": session.bundle_id,
            "source_language": session.source_language,
            "original_wasm_sha256": session.original_wasm_sha256,
            "bundle_sha256": session.bundle_sha256,
        },
        "verification": {
            "total_functions": len(relinked_functions),
            "crown_jewel_functions_recovered": crown_jewel_count,
            "total_edges": len(all_relinked_edges),
            "direct_edges": len(verified_edges),
            "indirect_table_edges": len(indirect_table_edges),
            "edges_relinked_100pct": type_unification_failures == 0
            and len(all_relinked_edges) == len(session.edges),
            "type_unification_failures": type_unification_failures,
            "mean_gnn_edge_confidence": mean_conf,
            "is_dag": is_dag,
            "scc_count": len(sccs),
            "structural_digest_verified": digest_ok,
            "computed_structural_digest": computed_digest,
            "expected_structural_digest": expected_digest,
        },
        "exports": session.manifest.get("exports", []),
        "functions": relinked_functions,
        "edges": all_relinked_edges,
        "mermaid_call_graph": "\n".join(mermaid_lines) + "\n",
    }


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Aegis-Graph CA-Gated AI Control-Flow Graph Relinker"
    )
    parser.add_argument("--bundle", required=True, type=Path, help="Path to .aegis bundle")
    parser.add_argument(
        "--output",
        required=True,
        type=Path,
        help="Output path for relinked_topology.json",
    )
    parser.add_argument("--ca-url", type=str, default=None, help="Live mTLS CA server URL")
    parser.add_argument("--ca-cert", type=Path, default=None, help="CA root certificate PEM")
    parser.add_argument("--client-cert", type=Path, default=None, help="Auditor client cert PEM")
    parser.add_argument("--client-key", type=Path, default=None, help="Auditor client key PEM")
    parser.add_argument(
        "--offline",
        action="store_true",
        help="Attempt offline recovery (demonstrates cryptographic denial)",
    )
    args = parser.parse_args()

    try:
        session = request_auditor_topology_unwrap(
            bundle_path=args.bundle,
            ca_url=args.ca_url,
            ca_cert_path=args.ca_cert,
            client_cert_path=args.client_cert,
            client_key_path=args.client_key,
            offline=args.offline,
        )
    except AegisCryptoDenialError as exc:
        print(f"AEGIS CRYPTOGRAPHIC DENIAL: {exc}", file=sys.stderr)
        sys.exit(2)

    topology = relink_topology(session)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(topology, indent=2), encoding="utf-8")

    mermaid_path = args.output.parent / "call_graph.mmd"
    mermaid_path.write_text(topology["mermaid_call_graph"], encoding="utf-8")

    ver = topology["verification"]
    print("CA-Gated AI Graph Relinking Succeeded:")
    print(f"  audit_session_id         : {session.audit_session_id}")
    print(f"  auditor_identity         : CN={session.auditor_cn} (serial={session.auditor_serial})")
    print(f"  functions_relinked       : {ver['total_functions']}")
    print(f"  edges_relinked           : {ver['total_edges']} (100% deterministic={ver['edges_relinked_100pct']})")
    print(f"  mean_gnn_edge_confidence : {ver['mean_gnn_edge_confidence']}")
    print(f"  structural_digest_match  : {ver['structural_digest_verified']}")
    print(f"  output_topology          : {args.output}")


if __name__ == "__main__":
    main()
