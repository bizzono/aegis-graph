// Pure-Go (go/parser + go/ast) WebAssembly 1.0 binary compiler for Aegis-Graph Go targets.
// Compiles multi-function Go files with int32 arithmetic, bitwise ops, comparisons,
// if/else, assignments, returns, inter-function calls, and //go:wasmexport directives
// directly into compact, standalone .wasm binaries without a 1.8MB GC runtime.
package main

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"strconv"
	"strings"
)

func uleb128(v uint32) []byte {
	var out []byte
	for {
		b := byte(v & 0x7f)
		v >>= 7
		if v != 0 {
			b |= 0x80
		}
		out = append(out, b)
		if v == 0 {
			break
		}
	}
	return out
}

func sleb128(v int32) []byte {
	var out []byte
	val := v
	for {
		b := byte(val & 0x7f)
		val >>= 7
		done := (val == 0 && (b&0x40) == 0) || (val == -1 && (b&0x40) != 0)
		if !done {
			b |= 0x80
		}
		out = append(out, b)
		if done {
			break
		}
	}
	return out
}

func encodeSection(id byte, payload []byte) []byte {
	out := []byte{id}
	out = append(out, uleb128(uint32(len(payload)))...)
	out = append(out, payload...)
	return out
}

func encodeStr(s string) []byte {
	b := []byte(s)
	out := uleb128(uint32(len(b)))
	out = append(out, b...)
	return out
}

type funcMeta struct {
	decl       *ast.FuncDecl
	name       string
	exportName string
	params     []string
}

func parseExportDirective(doc *ast.CommentGroup) string {
	if doc == nil {
		return ""
	}
	for _, c := range doc.List {
		txt := strings.TrimSpace(c.Text)
		if strings.HasPrefix(txt, "//go:wasmexport ") {
			return strings.TrimSpace(strings.TrimPrefix(txt, "//go:wasmexport "))
		}
		if strings.HasPrefix(txt, "//export ") {
			return strings.TrimSpace(strings.TrimPrefix(txt, "//export "))
		}
	}
	return ""
}

func compileGoToWasm(srcPath string) ([]byte, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, srcPath, nil, parser.ParseComments)
	if err != nil {
		return nil, fmt.Errorf("go/parser failed: %w", err)
	}

	var funcs []funcMeta
	for _, decl := range file.Decls {
		fd, ok := decl.(*ast.FuncDecl)
		if !ok || fd.Name == nil || fd.Name.Name == "main" || fd.Name.Name == "init" {
			continue
		}
		var params []string
		if fd.Type.Params != nil {
			for _, field := range fd.Type.Params.List {
				for _, id := range field.Names {
					params = append(params, id.Name)
				}
			}
		}
		exp := parseExportDirective(fd.Doc)
		funcs = append(funcs, funcMeta{
			decl:       fd,
			name:       fd.Name.Name,
			exportName: exp,
			params:     params,
		})
	}
	if len(funcs) == 0 {
		return nil, fmt.Errorf("no compilable functions found in %s", srcPath)
	}

	funcIndex := make(map[string]uint32, len(funcs))
	for i, fn := range funcs {
		funcIndex[fn.name] = uint32(i)
	}

	var typePayloads []byte
	var funcPayloads []byte
	var exportEntries [][]byte
	var codePayloads []byte

	typePayloads = append(typePayloads, uleb128(uint32(len(funcs)))...)
	funcPayloads = append(funcPayloads, uleb128(uint32(len(funcs)))...)
	codePayloads = append(codePayloads, uleb128(uint32(len(funcs)))...)

	for i, fn := range funcs {
		// Type: (i32 * params) -> (i32)
		typePayloads = append(typePayloads, 0x60)
		typePayloads = append(typePayloads, uleb128(uint32(len(fn.params)))...)
		for range fn.params {
			typePayloads = append(typePayloads, 0x7f)
		}
		typePayloads = append(typePayloads, 0x01, 0x7f)
		funcPayloads = append(funcPayloads, uleb128(uint32(i))...)

		if fn.exportName != "" {
			var exp []byte
			exp = append(exp, encodeStr(fn.exportName)...)
			exp = append(exp, 0x00)
			exp = append(exp, uleb128(uint32(i))...)
			exportEntries = append(exportEntries, exp)
		}

		locals := make(map[string]uint32)
		for idx, p := range fn.params {
			locals[p] = uint32(idx)
		}
		extraLocals := uint32(0)
		ensureLocal := func(name string) uint32 {
			if idx, ok := locals[name]; ok {
				return idx
			}
			idx := uint32(len(fn.params)) + extraLocals
			locals[name] = idx
			extraLocals++
			return idx
		}

		var code []byte
		var emitExpr func(e ast.Expr) error
		emitExpr = func(e ast.Expr) error {
			switch ex := e.(type) {
			case *ast.ParenExpr:
				return emitExpr(ex.X)
			case *ast.BasicLit:
				if ex.Kind != token.INT {
					return fmt.Errorf("unsupported literal %s", ex.Value)
				}
				v, err := strconv.ParseInt(ex.Value, 0, 32)
				if err != nil {
					return err
				}
				code = append(code, 0x41)
				code = append(code, sleb128(int32(v))...)
				return nil
			case *ast.Ident:
				idx, ok := locals[ex.Name]
				if !ok {
					return fmt.Errorf("unknown identifier %q in %s", ex.Name, fn.name)
				}
				code = append(code, 0x20)
				code = append(code, uleb128(idx)...)
				return nil
			case *ast.UnaryExpr:
				if ex.Op == token.SUB {
					code = append(code, 0x41, 0x00)
					if err := emitExpr(ex.X); err != nil {
						return err
					}
					code = append(code, 0x6b)
					return nil
				}
				return fmt.Errorf("unsupported unary op %v", ex.Op)
			case *ast.BinaryExpr:
				if err := emitExpr(ex.X); err != nil {
					return err
				}
				if err := emitExpr(ex.Y); err != nil {
					return err
				}
				switch ex.Op {
				case token.ADD:
					code = append(code, 0x6a)
				case token.SUB:
					code = append(code, 0x6b)
				case token.MUL:
					code = append(code, 0x6c)
				case token.QUO:
					code = append(code, 0x6d)
				case token.REM:
					code = append(code, 0x6f)
				case token.AND:
					code = append(code, 0x71)
				case token.OR:
					code = append(code, 0x72)
				case token.XOR:
					code = append(code, 0x73)
				case token.SHL:
					code = append(code, 0x74)
				case token.SHR:
					code = append(code, 0x75)
				case token.EQL:
					code = append(code, 0x46)
				case token.NEQ:
					code = append(code, 0x47)
				case token.LSS:
					code = append(code, 0x48)
				case token.GTR:
					code = append(code, 0x4a)
				case token.LEQ:
					code = append(code, 0x4c)
				case token.GEQ:
					code = append(code, 0x4e)
				case token.LOR:
					code = append(code, 0x72)
				case token.LAND:
					code = append(code, 0x71)
				default:
					return fmt.Errorf("unsupported binary op %v", ex.Op)
				}
				return nil
			case *ast.CallExpr:
				id, ok := ex.Fun.(*ast.Ident)
				if !ok {
					return fmt.Errorf("unsupported call expression")
				}
				calleeIdx, ok := funcIndex[id.Name]
				if !ok {
					return fmt.Errorf("unknown callee %q in %s", id.Name, fn.name)
				}
				for _, arg := range ex.Args {
					if err := emitExpr(arg); err != nil {
						return err
					}
				}
				code = append(code, 0x10)
				code = append(code, uleb128(calleeIdx)...)
				return nil
			default:
				return fmt.Errorf("unsupported expression %T in %s", e, fn.name)
			}
		}

		var emitStmts func(stmts []ast.Stmt) error
		emitStmts = func(stmts []ast.Stmt) error {
			for _, st := range stmts {
				switch s := st.(type) {
				case *ast.AssignStmt:
					if len(s.Lhs) != 1 || len(s.Rhs) != 1 {
						return fmt.Errorf("multi-assignment unsupported in %s", fn.name)
					}
					lhs, ok := s.Lhs[0].(*ast.Ident)
					if !ok {
						return fmt.Errorf("non-ident lhs in %s", fn.name)
					}
					idx := ensureLocal(lhs.Name)
					if err := emitExpr(s.Rhs[0]); err != nil {
						return err
					}
					code = append(code, 0x21)
					code = append(code, uleb128(idx)...)
				case *ast.ReturnStmt:
					if len(s.Results) != 1 {
						return fmt.Errorf("return must have 1 value in %s", fn.name)
					}
					if err := emitExpr(s.Results[0]); err != nil {
						return err
					}
					code = append(code, 0x0f)
				case *ast.IfStmt:
					if err := emitExpr(s.Cond); err != nil {
						return err
					}
					code = append(code, 0x04, 0x40) // if void
					if err := emitStmts(s.Body.List); err != nil {
						return err
					}
					if s.Else != nil {
						code = append(code, 0x05)
						switch eb := s.Else.(type) {
						case *ast.BlockStmt:
							if err := emitStmts(eb.List); err != nil {
								return err
							}
						case *ast.IfStmt:
							if err := emitStmts([]ast.Stmt{eb}); err != nil {
								return err
							}
						}
					}
					code = append(code, 0x0b)
				default:
					return fmt.Errorf("unsupported statement %T in %s", st, fn.name)
				}
			}
			return nil
		}

		if err := emitStmts(fn.decl.Body.List); err != nil {
			return nil, err
		}
		// Fallback return 0 + end
		code = append(code, 0x41, 0x00, 0x0b)

		var body []byte
		if extraLocals > 0 {
			body = append(body, 0x01)
			body = append(body, uleb128(extraLocals)...)
			body = append(body, 0x7f)
		} else {
			body = append(body, 0x00)
		}
		body = append(body, code...)

		codePayloads = append(codePayloads, uleb128(uint32(len(body)))...)
		codePayloads = append(codePayloads, body...)
	}

	var exportPayloads []byte
	exportPayloads = append(exportPayloads, uleb128(uint32(len(exportEntries)))...)
	for _, e := range exportEntries {
		exportPayloads = append(exportPayloads, e...)
	}

	var wasm []byte
	wasm = append(wasm, 0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00)
	wasm = append(wasm, encodeSection(1, typePayloads)...)
	wasm = append(wasm, encodeSection(3, funcPayloads)...)
	wasm = append(wasm, encodeSection(7, exportPayloads)...)
	wasm = append(wasm, encodeSection(10, codePayloads)...)
	return wasm, nil
}

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintf(os.Stderr, "Usage: compile_wasm <input.go> <output.wasm>\n")
		os.Exit(1)
	}
	wasm, err := compileGoToWasm(os.Args[1])
	if err != nil {
		fmt.Fprintf(os.Stderr, "go-to-wasm compile error: %v\n", err)
		os.Exit(1)
	}
	if err := os.WriteFile(os.Args[2], wasm, 0644); err != nil {
		fmt.Fprintf(os.Stderr, "write wasm error: %v\n", err)
		os.Exit(1)
	}
}
