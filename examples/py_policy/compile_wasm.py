#!/usr/bin/env python3
"""Pure-Python AST-to-WebAssembly 1.0 binary compiler for Aegis-Graph Python targets.

Compiles multi-function Python modules (int arithmetic, bitwise ops, comparisons,
if/elif/else, assignments, returns, and inter-function calls) into compact,
executable `.wasm` binaries ready for `aegis protect`.
"""
import ast
import sys
from pathlib import Path
from typing import Dict, List


def uleb128(value: int) -> bytes:
    out = bytearray()
    v = value & 0xFFFFFFFF
    while True:
        b = v & 0x7F
        v >>= 7
        if v != 0:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)


def sleb128(value: int) -> bytes:
    out = bytearray()
    v = int(value)
    while True:
        b = v & 0x7F
        v >>= 7
        if (v == 0 and (b & 0x40) == 0) or (v == -1 and (b & 0x40) != 0):
            out.append(b)
            break
        out.append(b | 0x80)
    return bytes(out)


def encode_section(sec_id: int, payload: bytes) -> bytes:
    return bytes([sec_id]) + uleb128(len(payload)) + payload


def encode_str(text: str) -> bytes:
    raw = text.encode("utf-8")
    return uleb128(len(raw)) + raw


def compile_python_to_wasm(source: str) -> bytes:
    tree = ast.parse(source)
    funcs = [node for node in tree.body if isinstance(node, ast.FunctionDef)]
    if not funcs:
        raise ValueError("Python module contains no top-level functions")

    func_indices: Dict[str, int] = {fn.name: i for i, fn in enumerate(funcs)}

    type_entries: List[bytes] = []
    func_type_indices: List[int] = []
    export_entries: List[bytes] = []
    code_bodies: List[bytes] = []

    for idx, fn in enumerate(funcs):
        param_names = [a.arg for a in fn.args.args]
        type_entries.append(
            bytes([0x60])
            + uleb128(len(param_names))
            + bytes([0x7F] * len(param_names))
            + bytes([0x01, 0x7F])
        )
        func_type_indices.append(idx)

        # Export all non-private functions (or specifically entrypoint functions)
        if not fn.name.startswith("_"):
            export_entries.append(encode_str(fn.name) + bytes([0x00]) + uleb128(idx))

        locals_map: Dict[str, int] = {name: i for i, name in enumerate(param_names)}
        extra_locals = 0

        def get_or_add_local(var_name: str) -> int:
            nonlocal extra_locals
            if var_name not in locals_map:
                locals_map[var_name] = len(param_names) + extra_locals
                extra_locals += 1
            return locals_map[var_name]

        code = bytearray()

        def emit_expr(expr: ast.expr) -> None:
            if isinstance(expr, ast.Constant) and isinstance(expr.value, int):
                code.append(0x41)
                code.extend(sleb128(expr.value))
            elif isinstance(expr, ast.Name):
                if expr.id not in locals_map:
                    raise ValueError(f"Unknown variable '{expr.id}' in {fn.name}")
                code.append(0x20)
                code.extend(uleb128(locals_map[expr.id]))
            elif isinstance(expr, ast.UnaryOp) and isinstance(expr.op, ast.USub):
                code.extend([0x41, 0x00])
                emit_expr(expr.operand)
                code.append(0x6B)
            elif isinstance(expr, ast.BinOp):
                emit_expr(expr.left)
                emit_expr(expr.right)
                op_map = {
                    ast.Add: 0x6A,
                    ast.Sub: 0x6B,
                    ast.Mult: 0x6C,
                    ast.FloorDiv: 0x6D,
                    ast.Div: 0x6D,
                    ast.Mod: 0x6F,
                    ast.BitAnd: 0x71,
                    ast.BitOr: 0x72,
                    ast.BitXor: 0x73,
                    ast.LShift: 0x74,
                    ast.RShift: 0x75,
                }
                op_type = type(expr.op)
                if op_type not in op_map:
                    raise ValueError(f"Unsupported binary op {op_type.__name__}")
                code.append(op_map[op_type])
            elif isinstance(expr, ast.Compare) and len(expr.ops) == 1:
                emit_expr(expr.left)
                emit_expr(expr.comparators[0])
                cmp_map = {
                    ast.Eq: 0x46,
                    ast.NotEq: 0x47,
                    ast.Lt: 0x48,
                    ast.Gt: 0x4A,
                    ast.LtE: 0x4C,
                    ast.GtE: 0x4E,
                }
                cmp_type = type(expr.ops[0])
                if cmp_type not in cmp_map:
                    raise ValueError(f"Unsupported compare op {cmp_type.__name__}")
                code.append(cmp_map[cmp_type])
            elif isinstance(expr, ast.Call) and isinstance(expr.func, ast.Name):
                callee = expr.func.id
                if callee not in func_indices:
                    raise ValueError(f"Unknown function call '{callee}' in {fn.name}")
                for arg in expr.args:
                    emit_expr(arg)
                code.append(0x10)
                code.extend(uleb128(func_indices[callee]))
            else:
                raise ValueError(f"Unsupported Python AST expression: {ast.dump(expr)}")

        def emit_stmts(stmts: List[ast.stmt]) -> None:
            for stmt in stmts:
                if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
                    lidx = get_or_add_local(stmt.targets[0].id)
                    emit_expr(stmt.value)
                    code.append(0x21)
                    code.extend(uleb128(lidx))
                elif isinstance(stmt, ast.Return) and stmt.value is not None:
                    emit_expr(stmt.value)
                    code.append(0x0F)
                elif isinstance(stmt, ast.If):
                    emit_expr(stmt.test)
                    code.extend([0x04, 0x40])  # if (void)
                    emit_stmts(stmt.body)
                    if stmt.orelse:
                        code.append(0x05)  # else
                        emit_stmts(stmt.orelse)
                    code.append(0x0B)  # end
                elif isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant):
                    # Skip docstrings
                    continue
                else:
                    raise ValueError(f"Unsupported Python statement: {ast.dump(stmt)}")

        emit_stmts(fn.body)
        code.extend([0x41, 0x00, 0x0B])  # fallback i32.const 0; end

        locals_header = (
            bytes([0x01]) + uleb128(extra_locals) + bytes([0x7F])
            if extra_locals > 0
            else bytes([0x00])
        )
        body = locals_header + bytes(code)
        code_bodies.append(uleb128(len(body)) + body)

    type_sec = encode_section(1, uleb128(len(type_entries)) + b"".join(type_entries))
    func_sec = encode_section(
        3, uleb128(len(func_type_indices)) + b"".join(uleb128(i) for i in func_type_indices)
    )
    export_sec = encode_section(7, uleb128(len(export_entries)) + b"".join(export_entries))
    code_sec = encode_section(10, uleb128(len(code_bodies)) + b"".join(code_bodies))

    return b"\x00asm\x01\x00\x00\x00" + type_sec + func_sec + export_sec + code_sec


def main() -> None:
    if len(sys.argv) != 3:
        print("Usage: compile_wasm.py <input.py> <output.wasm>", file=sys.stderr)
        sys.exit(1)
    src = Path(sys.argv[1]).read_text(encoding="utf-8")
    wasm_bytes = compile_python_to_wasm(src)
    Path(sys.argv[2]).write_bytes(wasm_bytes)


if __name__ == "__main__":
    main()
