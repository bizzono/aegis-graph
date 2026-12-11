#!/usr/bin/env node
/**
 * Zero-dependency TypeScript-subset to WebAssembly 1.0 binary compiler for Aegis-Graph.
 * Compiles typed i32 functions (if/return/let/const/arithmetic/bitwise/inter-function calls)
 * directly to a valid, multi-function .wasm binary with preserved call-graph edges.
 */
import fs from "node:fs";

function uleb128(n) {
  const out = [];
  let v = n >>> 0;
  do {
    let b = v & 0x7f;
    v >>>= 7;
    if (v !== 0) b |= 0x80;
    out.push(b);
  } while (v !== 0);
  return out;
}

function sleb128(n) {
  const out = [];
  let v = n | 0;
  while (true) {
    const b = v & 0x7f;
    v >>= 7;
    const done = (v === 0 && (b & 0x40) === 0) || (v === -1 && (b & 0x40) !== 0);
    out.push(done ? b : b | 0x80);
    if (done) break;
  }
  return out;
}

function section(id, payload) {
  return [id, ...uleb128(payload.length), ...payload];
}

function encodeString(s) {
  const bytes = Buffer.from(s, "utf8");
  return [...uleb128(bytes.length), ...bytes];
}

// Tokenizer for the TypeScript numeric subset
function tokenize(src) {
  const stripped = src.replace(/\/\/[^\n]*/g, "").replace(/\/\*[\s\S]*?\*\//g, "");
  const re = /\s*(?:(>=|<=|==|!=|\d+|[A-Za-z_][A-Za-z0-9_]*|[(){},;:=+\-*/%^<>]))/gy;
  const tokens = [];
  let idx = 0;
  while (idx < stripped.length) {
    re.lastIndex = idx;
    const m = re.exec(stripped);
    if (!m) {
      const ch = stripped[idx];
      if (/\s/.test(ch)) {
        idx++;
        continue;
      }
      throw new Error(`Unexpected token near: ${stripped.slice(idx, idx + 20)}`);
    }
    tokens.push(m[1]);
    idx = re.lastIndex;
  }
  return tokens;
}

class Parser {
  constructor(tokens) {
    this.tokens = tokens;
    this.pos = 0;
  }
  peek(offset = 0) {
    return this.tokens[this.pos + offset];
  }
  next() {
    return this.tokens[this.pos++];
  }
  expect(tok) {
    const got = this.next();
    if (got !== tok) throw new Error(`Expected '${tok}', got '${got}' at pos ${this.pos}`);
  }
  parseModule() {
    const funcs = [];
    while (this.pos < this.tokens.length) {
      let exported = false;
      if (this.peek() === "export") {
        this.next();
        exported = true;
      }
      this.expect("function");
      const name = this.next();
      this.expect("(");
      const params = [];
      while (this.peek() !== ")") {
        const pName = this.next();
        if (this.peek() === ":") {
          this.next();
          this.next(); // type annotation (number/i32)
        }
        params.push(pName);
        if (this.peek() === ",") this.next();
      }
      this.expect(")");
      if (this.peek() === ":") {
        this.next();
        this.next(); // return type
      }
      const body = this.parseBlock();
      funcs.push({ name, exported, params, body });
    }
    return funcs;
  }
  parseBlock() {
    this.expect("{");
    const stmts = [];
    while (this.peek() !== "}") {
      stmts.push(this.parseStmt());
    }
    this.expect("}");
    return stmts;
  }
  parseStmt() {
    const t = this.peek();
    if (t === "if") {
      this.next();
      this.expect("(");
      const cond = this.parseExpr();
      this.expect(")");
      const thenBlock = this.parseBlock();
      let elseBlock = null;
      if (this.peek() === "else") {
        this.next();
        elseBlock = this.peek() === "if" ? [this.parseStmt()] : this.parseBlock();
      }
      return { kind: "if", cond, thenBlock, elseBlock };
    }
    if (t === "const" || t === "let") {
      this.next();
      const name = this.next();
      if (this.peek() === ":") {
        this.next();
        this.next();
      }
      this.expect("=");
      const expr = this.parseExpr();
      this.expect(";");
      return { kind: "decl", name, expr };
    }
    if (t === "return") {
      this.next();
      const expr = this.parseExpr();
      this.expect(";");
      return { kind: "return", expr };
    }
    throw new Error(`Unsupported statement starting with '${t}'`);
  }
  parseExpr() {
    return this.parseCmp();
  }
  parseCmp() {
    let left = this.parseBitXor();
    while (["<", ">", "<=", ">=", "==", "!="].includes(this.peek())) {
      const op = this.next();
      const right = this.parseBitXor();
      left = { kind: "bin", op, left, right };
    }
    return left;
  }
  parseBitXor() {
    let left = this.parseAdd();
    while (this.peek() === "^") {
      const op = this.next();
      const right = this.parseAdd();
      left = { kind: "bin", op, left, right };
    }
    return left;
  }
  parseAdd() {
    let left = this.parseMul();
    while (this.peek() === "+" || this.peek() === "-") {
      const op = this.next();
      const right = this.parseMul();
      left = { kind: "bin", op, left, right };
    }
    return left;
  }
  parseMul() {
    let left = this.parseUnary();
    while (this.peek() === "*" || this.peek() === "/" || this.peek() === "%") {
      const op = this.next();
      const right = this.parseUnary();
      left = { kind: "bin", op, left, right };
    }
    return left;
  }
  parseUnary() {
    if (this.peek() === "-") {
      this.next();
      return { kind: "bin", op: "-", left: { kind: "num", val: 0 }, right: this.parseUnary() };
    }
    return this.parsePrimary();
  }
  parsePrimary() {
    const t = this.next();
    if (t === "(") {
      const e = this.parseExpr();
      this.expect(")");
      return e;
    }
    if (/^\d+$/.test(t)) {
      return { kind: "num", val: parseInt(t, 10) };
    }
    if (this.peek() === "(") {
      this.next();
      const args = [];
      while (this.peek() !== ")") {
        args.push(this.parseExpr());
        if (this.peek() === ",") this.next();
      }
      this.expect(")");
      return { kind: "call", name: t, args };
    }
    return { kind: "var", name: t };
  }
}

function compileToWasm(tsSource) {
  const parser = new Parser(tokenize(tsSource));
  const funcs = parser.parseModule();
  const funcIndex = new Map(funcs.map((f, i) => [f.name, i]));

  const typeEntries = [];
  const funcTypes = [];
  const exportEntries = [];
  const codeBodies = [];

  for (let i = 0; i < funcs.length; i++) {
    const f = funcs[i];
    // Type: (i32 * params.length) -> (i32)
    typeEntries.push([
      0x60,
      ...uleb128(f.params.length),
      ...f.params.map(() => 0x7f),
      0x01,
      0x7f,
    ]);
    funcTypes.push(i);
    if (f.exported) {
      exportEntries.push([...encodeString(f.name), 0x00, ...uleb128(i)]);
    }

    const locals = new Map();
    f.params.forEach((p, idx) => locals.set(p, idx));
    let extraLocals = 0;
    const ensureLocal = (name) => {
      if (!locals.has(name)) {
        locals.set(name, f.params.length + extraLocals);
        extraLocals++;
      }
      return locals.get(name);
    };

    const instrs = [];
    const emitExpr = (e) => {
      if (e.kind === "num") {
        instrs.push(0x41, ...sleb128(e.val));
      } else if (e.kind === "var") {
        if (!locals.has(e.name)) throw new Error(`Unknown variable '${e.name}' in ${f.name}`);
        instrs.push(0x20, ...uleb128(locals.get(e.name)));
      } else if (e.kind === "call") {
        if (!funcIndex.has(e.name)) throw new Error(`Unknown function '${e.name}' in ${f.name}`);
        for (const a of e.args) emitExpr(a);
        instrs.push(0x10, ...uleb128(funcIndex.get(e.name)));
      } else if (e.kind === "bin") {
        emitExpr(e.left);
        emitExpr(e.right);
        const opMap = {
          "+": 0x6a,
          "-": 0x6b,
          "*": 0x6c,
          "/": 0x6d,
          "%": 0x6f,
          "^": 0x73,
          "==": 0x46,
          "!=": 0x47,
          "<": 0x48,
          ">": 0x4a,
          "<=": 0x4c,
          ">=": 0x4e,
        };
        instrs.push(opMap[e.op]);
      }
    };
    const emitStmts = (stmts) => {
      for (const s of stmts) {
        if (s.kind === "decl") {
          const idx = ensureLocal(s.name);
          emitExpr(s.expr);
          instrs.push(0x21, ...uleb128(idx));
        } else if (s.kind === "return") {
          emitExpr(s.expr);
          instrs.push(0x0f);
        } else if (s.kind === "if") {
          emitExpr(s.cond);
          instrs.push(0x04, 0x40); // if (empty)
          emitStmts(s.thenBlock);
          if (s.elseBlock) {
            instrs.push(0x05);
            emitStmts(s.elseBlock);
          }
          instrs.push(0x0b);
        }
      }
    };

    emitStmts(f.body);
    // Fallback return 0 if control reaches end
    instrs.push(0x41, 0x00, 0x0b);

    const localDecl = extraLocals > 0 ? [0x01, ...uleb128(extraLocals), 0x7f] : [0x00];
    const bodyBytes = [...localDecl, ...instrs];
    codeBodies.push([...uleb128(bodyBytes.length), ...bodyBytes]);
  }

  const wasm = [
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...section(1, [...uleb128(typeEntries.length), ...typeEntries.flat()]),
    ...section(3, [...uleb128(funcTypes.length), ...funcTypes.flatMap(uleb128)]),
    ...section(7, [...uleb128(exportEntries.length), ...exportEntries.flat()]),
    ...section(10, [...uleb128(codeBodies.length), ...codeBodies.flat()]),
  ];
  return Buffer.from(wasm);
}

const [, , inFile, outFile] = process.argv;
if (!inFile || !outFile) {
  console.error("Usage: node compile_wasm.mjs <input.ts> <output.wasm>");
  process.exit(1);
}
const src = fs.readFileSync(inFile, "utf8");
const bin = compileToWasm(src);
fs.writeFileSync(outFile, bin);
