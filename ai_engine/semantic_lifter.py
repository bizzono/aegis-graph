#!/usr/bin/env python3
"""CA-Gated AI Semantic Lifter & Forensic Decompiler.

Takes the verified `relinked_topology.json` produced by `graph_relinker.py`, lifts each
relinked Wasm function via symbolic stack-to-SSA AST reconstruction, and optionally
refines naming & comments via an OpenAI- or Ollama-compatible LLM endpoint.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import warnings
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

try:
    from urllib3.exceptions import NotOpenSSLWarning

    warnings.filterwarnings("ignore", category=NotOpenSSLWarning)
except Exception:
    pass

import requests

BINOPS = {
    "i32.add": "+",
    "i64.add": "+",
    "f32.add": "+",
    "f64.add": "+",
    "i32.sub": "-",
    "i64.sub": "-",
    "f32.sub": "-",
    "f64.sub": "-",
    "i32.mul": "*",
    "i64.mul": "*",
    "f32.mul": "*",
    "f64.mul": "*",
    "i32.div_s": "/",
    "i32.div_u": "/",
    "i64.div_s": "/",
    "f64.div": "/",
    "i32.rem_s": "%",
    "i32.rem_u": "%",
    "i64.rem_s": "%",
    "i32.and": "&",
    "i64.and": "&",
    "i32.or": "|",
    "i64.or": "|",
    "i32.xor": "^",
    "i64.xor": "^",
    "i32.shl": "<<",
    "i64.shl": "<<",
    "i32.shr_s": ">>",
    "i32.shr_u": ">>",
    "i64.shr_s": ">>",
    "i32.eq": "==",
    "i64.eq": "==",
    "f64.eq": "==",
    "i32.ne": "!=",
    "i64.ne": "!=",
    "f64.ne": "!=",
    "i32.lt_s": "<",
    "i32.lt_u": "<",
    "i64.lt_s": "<",
    "f64.lt": "<",
    "i32.gt_s": ">",
    "i32.gt_u": ">",
    "i64.gt_s": ">",
    "f64.gt": ">",
    "i32.le_s": "<=",
    "i32.le_u": "<=",
    "i64.le_s": "<=",
    "f64.le": "<=",
    "i32.ge_s": ">=",
    "i32.ge_u": ">=",
    "i64.ge_s": ">=",
    "f64.ge": ">=",
}

LANG_TYPE_MAP = {
    "rust": {"i32": "i32", "i64": "i64", "f32": "f32", "f64": "f64"},
    "c": {"i32": "int32_t", "i64": "int64_t", "f32": "float", "f64": "double"},
    "python": {"i32": "int", "i64": "int", "f32": "float", "f64": "float"},
    "typescript": {"i32": "number", "i64": "bigint", "f32": "number", "f64": "number"},
}

LANG_EXT = {
    "rust": "rs",
    "c": "c",
    "python": "py",
    "typescript": "ts",
}


def lift_function_ssa(
    fn_rec: Dict[str, Any],
    all_fn_sigs: Dict[str, Tuple[List[str], List[str]]],
    target_lang: str,
) -> str:
    """Symbolically lifts relinked Wasm stack instructions into structured target-language code."""
    name = fn_rec["reconstructed_name"]
    params = fn_rec["params"]
    results = fn_rec["results"]
    locals_spec = fn_rec["locals"]
    ir = fn_rec["instruction_ir_relinked"]
    role = fn_rec["structural_role"]

    num_params = len(params)
    extra_locals: List[str] = []
    for cnt, vt in locals_spec:
        extra_locals.extend([vt] * cnt)

    def var_name(idx: int) -> str:
        if idx < num_params:
            return f"arg{idx}"
        return f"v{idx - num_params}"

    tmap = LANG_TYPE_MAP[target_lang]
    lines: List[str] = []

    # Function header
    if target_lang == "rust":
        pub_prefix = "#[no_mangle]\npub extern \"C\" " if fn_rec.get("export_name") else ""
        p_str = ", ".join(f"arg{i}: {tmap.get(t, 'i32')}" for i, t in enumerate(params))
        r_str = f" -> {tmap.get(results[0], 'i32')}" if results else ""
        lines.append(f"// GNN Role: {role} | Opaque ID: {fn_rec['opaque_fn_id']}")
        lines.append(f"{pub_prefix}fn {name}({p_str}){r_str} {{")
        for i, vt in enumerate(extra_locals):
            zero = "0.0" if vt.startswith("f") else "0"
            lines.append(f"    let mut v{i}: {tmap.get(vt, 'i32')} = {zero};")
    elif target_lang == "c":
        p_str = ", ".join(f"{tmap.get(t, 'int32_t')} arg{i}" for i, t in enumerate(params)) or "void"
        r_str = tmap.get(results[0], "int32_t") if results else "void"
        lines.append(f"/* GNN Role: {role} | Opaque ID: {fn_rec['opaque_fn_id']} */")
        lines.append(f"{r_str} {name}({p_str}) {{")
        for i, vt in enumerate(extra_locals):
            lines.append(f"    {tmap.get(vt, 'int32_t')} v{i} = 0;")
    elif target_lang == "python":
        p_str = ", ".join(f"arg{i}: {tmap.get(t, 'int')}" for i, t in enumerate(params))
        r_str = f" -> {tmap.get(results[0], 'int')}" if results else " -> None"
        lines.append(f"def {name}({p_str}){r_str}:")
        lines.append(f'    """GNN Role: {role} | Opaque ID: {fn_rec["opaque_fn_id"]}"""')
        for i, vt in enumerate(extra_locals):
            zero = "0.0" if vt.startswith("f") else "0"
            lines.append(f"    v{i} = {zero}")
    else:  # typescript
        exp_prefix = "export " if fn_rec.get("export_name") else ""
        p_str = ", ".join(f"arg{i}: {tmap.get(t, 'number')}" for i, t in enumerate(params))
        r_str = f": {tmap.get(results[0], 'number')}" if results else ": void"
        lines.append(f"// GNN Role: {role} | Opaque ID: {fn_rec['opaque_fn_id']}")
        lines.append(f"{exp_prefix}function {name}({p_str}){r_str} {{")
        for i, _ in enumerate(extra_locals):
            lines.append(f"    let v{i}: number = 0;")

    # Symbolic stack simulation
    stack: List[str] = []
    block_stack: List[Tuple[str, bool]] = []  # (kind, produces_value)
    indent = 1
    tmp_counter = 0

    def emit(stmt: str) -> None:
        lines.append("    " * indent + stmt)

    def pop_expr() -> str:
        return stack.pop() if stack else "0"

    def emit_assign(lhs: str, rhs: str) -> None:
        if target_lang == "python":
            emit(f"{lhs} = {rhs}")
        else:
            emit(f"{lhs} = {rhs};")

    def emit_return(expr: str) -> None:
        if target_lang == "python":
            emit(f"return {expr}")
        else:
            emit(f"return {expr};")

    for idx, ins in enumerate(ir):
        parts = ins.split()
        if not parts:
            continue
        op = parts[0]

        if op in {"i32.const", "i64.const", "f32.const", "f64.const"}:
            stack.append(parts[1])
        elif op == "local.get":
            stack.append(var_name(int(parts[1])))
        elif op == "local.set":
            val = pop_expr()
            emit_assign(var_name(int(parts[1])), val)
        elif op == "local.tee":
            val = pop_expr()
            lhs = var_name(int(parts[1]))
            emit_assign(lhs, val)
            stack.append(lhs)
        elif op == "global.get":
            stack.append(f"global_{parts[1]}")
        elif op == "global.set":
            val = pop_expr()
            emit_assign(f"global_{parts[1]}", val)
        elif op in BINOPS:
            rhs = pop_expr()
            lhs = pop_expr()
            sym = BINOPS[op]
            if target_lang == "python" and sym == "/":
                sym = "//"
            stack.append(f"({lhs} {sym} {rhs})")
        elif op in {"i32.eqz", "i64.eqz"}:
            val = pop_expr()
            stack.append(f"({val} == 0)")
        elif op == "select":
            cond = pop_expr()
            val_false = pop_expr()
            val_true = pop_expr()
            if target_lang == "rust":
                stack.append(f"(if ({cond}) != 0 {{ {val_true} }} else {{ {val_false} }})")
            elif target_lang == "python":
                stack.append(f"({val_true} if ({cond}) != 0 else {val_false})")
            else:
                stack.append(f"(({cond}) ? ({val_true}) : ({val_false}))")
        elif op == "call":
            callee = parts[1]
            c_params, c_results = all_fn_sigs.get(callee, ([], ["i32"]))
            arg_exprs = [pop_expr() for _ in range(len(c_params))]
            arg_exprs.reverse()
            call_expr = f"{callee}({', '.join(arg_exprs)})"
            if c_results:
                tmp_counter += 1
                tmp_var = f"t{tmp_counter}"
                if target_lang == "rust":
                    emit(f"let {tmp_var} = {call_expr};")
                elif target_lang == "c":
                    emit(f"{tmap.get(c_results[0], 'int32_t')} {tmp_var} = {call_expr};")
                elif target_lang == "python":
                    emit(f"{tmp_var} = {call_expr}")
                else:
                    emit(f"const {tmp_var} = {call_expr};")
                stack.append(tmp_var)
            else:
                emit(call_expr if target_lang == "python" else f"{call_expr};")
        elif op == "call_indirect":
            idx_expr = pop_expr()
            call_expr = f"dispatch_table({idx_expr})"
            tmp_counter += 1
            tmp_var = f"t{tmp_counter}"
            if target_lang == "rust":
                emit(f"let {tmp_var} = {call_expr};")
            elif target_lang == "c":
                emit(f"int32_t {tmp_var} = {call_expr};")
            elif target_lang == "python":
                emit(f"{tmp_var} = {call_expr}")
            else:
                emit(f"const {tmp_var} = {call_expr};")
            stack.append(tmp_var)
        elif op == "call_import":
            imp_name = parts[1].replace("::", "_")
            call_expr = f"{imp_name}()"
            emit(call_expr if target_lang == "python" else f"{call_expr};")
            stack.append("0")
        elif op == "if":
            cond = pop_expr()
            has_result = "(result" in ins
            block_stack.append(("if", has_result))
            if target_lang == "rust":
                emit(f"if ({cond}) != 0 {{")
            elif target_lang == "python":
                emit(f"if ({cond}) != 0:")
            else:
                emit(f"if ({cond}) {{")
            indent += 1
        elif op == "else":
            if block_stack and block_stack[-1][1] and stack:
                emit_return(pop_expr())
            indent = max(1, indent - 1)
            if target_lang == "python":
                emit("else:")
            else:
                emit("} else {")
            indent += 1
        elif op == "block":
            has_result = "(result" in ins
            block_stack.append(("block", has_result))
            if target_lang != "python":
                emit("// block")
        elif op == "loop":
            has_result = "(result" in ins
            block_stack.append(("loop", has_result))
            if target_lang == "python":
                emit("while True:")
            else:
                emit("while (true) {")
            indent += 1
        elif op == "br_if":
            cond = pop_expr()
            if target_lang == "rust":
                emit(f"if ({cond}) != 0 {{ break; }}")
            elif target_lang == "python":
                emit(f"if ({cond}) != 0: break")
            else:
                emit(f"if ({cond}) break;")
        elif op == "br":
            emit("break" if target_lang == "python" else "break;")
        elif op == "return":
            if results:
                emit_return(pop_expr())
            else:
                emit("return" if target_lang == "python" else "return;")
        elif op == "drop":
            pop_expr()
        elif op == "end":
            if block_stack:
                kind, has_result = block_stack.pop()
                if kind in {"if", "loop"}:
                    if has_result and stack:
                        emit_return(pop_expr())
                    indent = max(1, indent - 1)
                    if target_lang != "python":
                        emit("}")
            else:
                # Final function `end`
                if results and stack:
                    emit_return(pop_expr())
        elif op in {"nop", "unreachable"}:
            continue
        elif ".load" in op:
            addr = pop_expr()
            stack.append(f"mem_load({addr})")
        elif ".store" in op:
            val = pop_expr()
            addr = pop_expr()
            emit(
                f"mem_store({addr}, {val})"
                if target_lang == "python"
                else f"mem_store({addr}, {val});"
            )

    if target_lang != "python":
        lines.append("}")
    return "\n".join(lines)


def try_llm_semantic_refinement(
    draft_source: str,
    topology: Dict[str, Any],
    target_lang: str,
) -> Tuple[str, str]:
    """Optional OpenAI / Ollama-compatible LLM semantic refinement pass.

    Configured via environment variables:
      - AEGIS_LLM_BASE_URL (default: https://api.openai.com/v1 if OPENAI_API_KEY set, or Ollama URL)
      - AEGIS_LLM_API_KEY  (or OPENAI_API_KEY)
      - AEGIS_LLM_MODEL    (default: gpt-4o-mini or llama3.1)
    Falls back cleanly to the deterministic SSA + GNN lifted source when unconfigured/offline.
    """
    base_url = os.environ.get("AEGIS_LLM_BASE_URL", "").strip()
    api_key = (
        os.environ.get("AEGIS_LLM_API_KEY", "").strip()
        or os.environ.get("OPENAI_API_KEY", "").strip()
    )
    model = os.environ.get("AEGIS_LLM_MODEL", "").strip()

    if not base_url and api_key:
        base_url = "https://api.openai.com/v1"
        model = model or "gpt-4o-mini"
    elif base_url and not model:
        model = "llama3.1"

    if not base_url:
        return (
            draft_source,
            "deterministic_ssa_gnn (no AEGIS_LLM_BASE_URL / OPENAI_API_KEY configured)",
        )

    endpoint = f"{base_url.rstrip('/')}/chat/completions"
    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"

    prompt = (
        f"You are an expert binary forensic reverse-engineer. Below is a CA-authorized, "
        f"GNN-relinked {target_lang} SSA lifting of a shattered WebAssembly module.\n"
        f"Preserve EVERY exported function name, exact arithmetic/bitwise logic, and call graph edge.\n"
        f"Improve local variable readability and add concise semantic doc comments. "
        f"Return ONLY valid {target_lang} code without markdown fences.\n\n"
        f"Call-graph summary: {len(topology['functions'])} functions, {len(topology['edges'])} edges.\n\n"
        f"{draft_source}"
    )

    try:
        resp = requests.post(
            endpoint,
            headers=headers,
            json={
                "model": model,
                "temperature": 0.1,
                "messages": [
                    {
                        "role": "system",
                        "content": "You lift relinked Wasm SSA IR into clean, verified idiomatic source code.",
                    },
                    {"role": "user", "content": prompt},
                ],
            },
            timeout=25,
        )
        if resp.status_code == 200:
            content = resp.json()["choices"][0]["message"]["content"].strip()
            # Strip accidental markdown code fences if present
            if content.startswith("```"):
                fence_lines = content.splitlines()
                content = "\n".join(fence_lines[1:-1] if fence_lines[-1].startswith("```") else fence_lines[1:])
            if content:
                return content, f"llm_refined ({model} via {base_url})"
        return (
            draft_source,
            f"deterministic_ssa_gnn (LLM HTTP {resp.status_code} fallback)",
        )
    except Exception as exc:
        return (
            draft_source,
            f"deterministic_ssa_gnn (LLM endpoint unreachable: {exc})",
        )


def build_forensic_report(
    topology: Dict[str, Any],
    source_filename: str,
    target_lang: str,
    lifter_mode: str,
) -> str:
    audit = topology["audit_session"]
    meta = topology["bundle_metadata"]
    ver = topology["verification"]

    fn_rows = []
    for fn in topology["functions"]:
        fn_rows.append(
            f"| `{fn['reconstructed_name']}` | `{fn['opaque_fn_id']}` | `{fn['structural_role']}` | "
            f"`({', '.join(fn['params'])}) -> ({', '.join(fn['results'])})` | "
            f"{fn['in_degree']} / {fn['out_degree']} | {fn['gnn_embedding_norm']} |"
        )

    edge_rows = []
    for e in topology["edges"]:
        edge_rows.append(
            f"| `{e['edge_id']}` | `{e['src_name']}` | `{e['dst_name']}` | "
            f"{e['call_site_index']} | `{e['type_unified']}` | **{e['gnn_confidence']:.4f}** |"
        )

    return "\n".join(
        [
            "# Aegis-Graph Authorized Forensic Reconstruction Report",
            "",
            "## 1. CA Audit Session Attestation",
            f"- **Audit Session ID**: `{audit['audit_session_id']}`",
            f"- **Auditor Identity**: `CN={audit['auditor_cn']}` (Serial: `{audit['auditor_serial']}`)",
            f"- **Issued At**: `{audit['issued_at']}`",
            f"- **Bundle ID**: `{meta['bundle_id']}`",
            f"- **Source Language**: `{meta['source_language']}` -> Lifted Target: `{target_lang}`",
            f"- **Original Wasm SHA-256**: `{meta['original_wasm_sha256']}`",
            f"- **Lifter Mode**: `{lifter_mode}`",
            "",
            "## 2. Deterministic Relinking & Verification Summary",
            f"- **Functions Recovered**: `{ver['total_functions']}`",
            f"- **Call-Graph Edges Relinked**: `{ver['total_edges']}` (`100% deterministic = {ver['edges_relinked_100pct']}`)",
            f"- **Wasm Type-Unification Failures**: `{ver['type_unification_failures']}`",
            f"- **Mean PyTorch GNN Edge Confidence**: `{ver['mean_gnn_edge_confidence']}`",
            f"- **Structural Digest Match**: `{ver['structural_digest_verified']}` (`{ver['computed_structural_digest'][:24]}...`)",
            f"- **Recovered Source Artifact**: `{source_filename}`",
            "",
            "## 3. Reconstructed Function Inventory",
            "| Function | Opaque ID | GNN Structural Role | Signature | In/Out Deg | Emb Norm |",
            "| --- | --- | --- | --- | --- | --- |",
            *fn_rows,
            "",
            "## 4. Relinked Call-Graph Dispatch Edges",
            "| Edge ID | Caller | Callee | Call Site | Type Unified | GNN Confidence |",
            "| --- | --- | --- | --- | --- | --- |",
            *(edge_rows or ["| *(none)* | - | - | - | - | - |"]),
            "",
            "## 5. Call-Graph Topology",
            "```mermaid",
            topology["mermaid_call_graph"].strip(),
            "```",
            "",
        ]
    )


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Aegis-Graph Semantic Lifter (SSA + Optional OpenAI/Ollama LLM)"
    )
    parser.add_argument("--topology", required=True, type=Path, help="relinked_topology.json path")
    parser.add_argument("--output-dir", required=True, type=Path, help="Directory for recovered files")
    parser.add_argument(
        "--target-lang",
        choices=["rust", "c", "python", "typescript"],
        default="rust",
        help="Target language for lifted source code",
    )
    args = parser.parse_args()

    topology = json.loads(args.topology.read_text(encoding="utf-8"))
    all_fn_sigs = {
        fn["reconstructed_name"]: (fn["params"], fn["results"])
        for fn in topology["functions"]
    }

    header_lines: List[str] = []
    if args.target_lang == "c":
        header_lines.append("#include <stdint.h>\n")
    elif args.target_lang == "rust":
        header_lines.append(
            f"// Recovered by Aegis-Graph AI Forensic Lifter (Audit Session: {topology['audit_session']['audit_session_id']})\n"
        )
    elif args.target_lang == "python":
        header_lines.append(
            f'"""Recovered by Aegis-Graph AI Forensic Lifter (Audit Session: {topology["audit_session"]["audit_session_id"]})."""\n'
        )
    else:
        header_lines.append(
            f"// Recovered by Aegis-Graph AI Forensic Lifter (Audit Session: {topology['audit_session']['audit_session_id']})\n"
        )

    lifted_blocks = [
        lift_function_ssa(fn, all_fn_sigs, args.target_lang)
        for fn in topology["functions"]
    ]
    draft_source = "\n\n".join(header_lines + lifted_blocks) + "\n"

    final_source, lifter_mode = try_llm_semantic_refinement(
        draft_source, topology, args.target_lang
    )

    args.output_dir.mkdir(parents=True, exist_ok=True)
    ext = LANG_EXT[args.target_lang]
    source_filename = f"recovered_module.{ext}"
    source_path = args.output_dir / source_filename
    source_path.write_text(final_source, encoding="utf-8")

    report_md = build_forensic_report(topology, source_filename, args.target_lang, lifter_mode)
    report_path = args.output_dir / "forensic_report.md"
    report_path.write_text(report_md, encoding="utf-8")

    print("AI Semantic Lifting Succeeded:")
    print(f"  lifter_mode      : {lifter_mode}")
    print(f"  recovered_source : {source_path}")
    print(f"  forensic_report  : {report_path}")


if __name__ == "__main__":
    main()
