# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Cross-function taint analysis for Java source, with the same model as ``taint_py`` (see its notes): taint labels
that carry the sink kinds already neutralised, per-method summaries with placeholders for the caller's arguments, a
fixed point over the call graph, constant folding with live-branch selection (``if``, ``?:``, ``switch``), and
position-precise tracking of lists, arrays and maps with constant keys.

It needs the optional ``tree-sitter`` and ``tree-sitter-java`` packages (``pip install tree-sitter tree-sitter-java``);
without them ``analyse`` returns nothing and ``available()`` is False. Methods resolve by name and argument count
across the project (no type inference), so a call can only gain paths, never lose them.
"""
from __future__ import annotations

import os
import re

from .taint_py import ALL, FIX_ROUNDS, NONE, SINK_INFO, V, clean, join_values, merge_t, union, with_fields

try:  # optional dependency
    import tree_sitter_java
    from tree_sitter import Language, Parser
    _LANG = Language(tree_sitter_java.language())
except Exception:  # noqa: BLE001 - not installed: the engine is simply off
    _LANG = None

SKIP = {".git", "node_modules", "target", "build", "out", ".idea", ".gradle"}
SOURCES = {"getParameter", "getHeader", "getHeaders", "getParameterValues", "getParameterMap", "getParameterNames", "getQueryString",
           "getCookies", "getInputStream", "getReader", "getPathInfo", "getRequestURI", "getRequestURL", "getHeaderNames", "getPart",
           "getParts", "getPathTranslated", "getRemoteUser"}
REQ_RECV = re.compile(r"(?i)req|request|http|servlet")
SAFE_CALLS = {"parseInt", "parseLong", "parseDouble", "parseFloat", "valueOf_int", "length", "size", "isEmpty", "equals", "equalsIgnoreCase",
              "contains", "startsWith", "endsWith", "matches", "indexOf", "lastIndexOf", "hashCode", "compareTo", "isDigit", "isLetter",
              "isNumeric", "booleanValue", "intValue", "longValue", "ordinal", "getClass", "getName_class", "currentTimeMillis", "nextInt",
              "nextDouble", "random", "println_noop", "toBinaryString", "toHexString", "randomUUID", "digest_len"}
MUTATORS = {"append", "insert", "add", "addAll", "put", "putAll", "set", "addElement", "push", "offer", "addFirst", "addLast", "setLength_x",
            "replace", "reverse", "write", "setAttribute_x", "load"}
MAPS = {"HashMap", "Hashtable", "LinkedHashMap", "TreeMap", "ConcurrentHashMap", "Properties", "WeakHashMap", "IdentityHashMap"}
LISTS = {"ArrayList", "LinkedList", "Vector", "Stack", "CopyOnWriteArrayList", "ArrayDeque", "LinkedHashSet", "HashSet", "TreeSet"}
SQL_CALLS = {"executeQuery", "executeUpdate", "execute", "addBatch", "prepareStatement", "prepareCall", "createQuery", "createSQLQuery",
             "createNativeQuery", "executeLargeUpdate", "nativeSQL"}
JDBC_TEMPLATE = {"query", "queryForObject", "queryForList", "queryForMap", "queryForRowSet", "queryForInt", "queryForLong", "update", "batchUpdate", "execute"}
PATH_NEW = {"File", "FileInputStream", "FileOutputStream", "FileReader", "FileWriter", "RandomAccessFile", "PrintWriter_file", "FileSystemResource"}
PATH_CALLS = {"Paths.get", "Path.of", "Files.readAllBytes", "Files.readAllLines", "Files.newInputStream", "Files.newOutputStream", "Files.write",
              "Files.delete", "Files.copy", "Files.move", "Files.lines", "Files.newBufferedReader", "Files.newBufferedWriter", "Files.list", "Files.walk"}
WRITER = {"print", "println", "write", "printf", "format", "append"}


def available() -> bool:
    return _LANG is not None


def _t(n) -> str:
    return n.text.decode("utf-8", "replace") if n is not None else ""


def sanitiser_kinds(name: str) -> set | None:
    """What a neutralising method makes safe, from its name; None when it is not one."""
    low = name.lower()
    if low in ("parseint", "parselong", "parsedouble", "parsefloat", "valueof_int", "tochar", "randomuuid"):
        return {ALL}
    if re.search(r"escape|encodefor|forhtml|forjava|forxml|forcss|forurl|sanitiz|clean|htmlencode|encodeurl|urlencode|encode$|encodehtml", low):
        if "ldap" in low:
            return {"ldap"}
        if "xpath" in low:
            return {"xpath"}
        if "sql" in low:
            return {"sql"}
        if "url" in low and "html" not in low:
            return {"html", "redirect", "xpath", "ldap"}
        return {"html", "xpath", "ldap"}
    return None


class Method:
    def __init__(self, node, file, cls):
        self.node, self.file, self.cls = node, file, cls
        self.name = _t(node.child_by_field_name("name"))
        ps = node.child_by_field_name("parameters")
        self.params = [_t(p.child_by_field_name("name")) for p in (ps.named_children if ps else []) if p.type in ("formal_parameter", "spread_parameter")]
        self.ret: dict = {}
        self.sinks: list[dict] = []


class Engine:
    def __init__(self):
        self.methods: dict[str, list[Method]] = {}
        self.all: list[Method] = []
        self.findings: dict[tuple, dict] = {}

    def load(self, root: str, max_files: int = 6000):
        parser = Parser(_LANG)
        n = 0
        for d, dirs, files in os.walk(root):
            dirs[:] = [x for x in dirs if x not in SKIP]
            for fn in files:
                if not fn.endswith(".java"):
                    continue
                n += 1
                if n > max_files:
                    return
                p = os.path.join(d, fn)
                try:
                    with open(p, "rb") as fh:
                        tree = parser.parse(fh.read())
                except OSError:
                    continue
                self._index(tree.root_node, os.path.relpath(p, root).replace("\\", "/"), None)

    def _index(self, node, rel, cls):
        for c in node.children:
            if c.type in ("class_declaration", "interface_declaration", "enum_declaration"):
                self._index(c, rel, _t(c.child_by_field_name("name")))
            elif c.type == "method_declaration" and c.child_by_field_name("body") is not None:
                m = Method(c, rel, cls)
                self.all.append(m)
                self.methods.setdefault(m.name, []).append(m)
            elif c.type in ("class_body", "program", "enum_body", "interface_body", "enum_body_declarations"):
                self._index(c, rel, cls)

    def run(self) -> list[dict]:
        for _ in range(FIX_ROUNDS):
            before = [(len(m.ret), len(m.sinks), tuple(sorted(map(str, m.ret)))) for m in self.all]
            for m in self.all:
                _An(self, m).run()
            if before == [(len(m.ret), len(m.sinks), tuple(sorted(map(str, m.ret)))) for m in self.all]:
                break
        return list(self.findings.values())

    def emit(self, kind, labels, file, line, desc, trail):
        for lab, cleaned in labels.items():
            if lab[0] != "S" or kind in cleaned or ALL in cleaned:
                continue
            key = (file, line, kind)
            if key in self.findings:
                continue
            cwe, name, sev = SINK_INFO[kind]
            _, src_desc, sfile, sline = lab
            self.findings[key] = {
                "engine": "sast", "rule_id": f"nervve.taint.java.{kind}", "source_tool": "myelin-taint", "file": file, "line": line,
                "cwe": cwe, "severity": sev, "title": f"Untrusted input reaches {desc} ({name})",
                "dataflow": {"source": {"file": sfile, "line": sline, "what": src_desc}, "steps": trail[:8],
                             "sink": {"file": file, "line": line, "what": desc}},
                "evidence": f"{src_desc} ({sfile}:{sline}) -> {desc} ({file}:{line})" + (f" through {len(trail)} call(s)" if trail else ""),
                "remediation": {"cmd": "Do not build commands from input; pass a fixed program and validated arguments.",
                                "code": "Do not evaluate input.", "sql": "Use PreparedStatement with bound parameters.",
                                "path": "Resolve the path, check it stays inside the intended directory, or use a fixed file name.",
                                "html": "Encode the value for HTML (for example with the OWASP Encoder) before writing it.",
                                "xpath": "Use XPath variables or encode the value.", "ldap": "Encode the value for LDAP filters.",
                                "deser": "Do not deserialise untrusted data.", "redirect": "Allow only trusted targets.",
                                "trust": "Validate data before storing it in the session.", "xml": "Disable external entities."}[kind]}


class _An:
    def __init__(self, eng, m):
        self.e, self.m = eng, m
        self.env: dict[str, V] = {p: V({("P", i): frozenset()}) for i, p in enumerate(m.params)}
        self.ret: dict = {}
        self.writers: set[str] = set()
        self.sessions: set[str] = set()

    def run(self):
        self.block(self.m.node.child_by_field_name("body"))
        self.m.ret = self.ret

    def sink(self, kind, v, node, desc):
        if not v.t:
            return
        line = node.start_point[0] + 1
        conc = {k: c for k, c in v.t.items() if k[0] == "S"}
        if conc:
            self.e.emit(kind, conc, self.m.file, line, desc, [])
        par = {k: c for k, c in v.t.items() if k[0] == "P"}
        if par and not any(r["kind"] == kind and r["line"] == line and r["file"] == self.m.file and set(r["labels"]) == set(par) for r in self.m.sinks):
            self.m.sinks.append({"kind": kind, "labels": par, "file": self.m.file, "line": line, "desc": desc})

    # ---- statements
    def block(self, n):
        if n is None:
            return
        if n.type in ("block", "constructor_body", "switch_block_statement_group"):
            for c in n.named_children:
                self.stmt(c)
        else:
            self.stmt(n)

    def stmt(self, n):
        t = n.type
        if t == "local_variable_declaration":
            for d in n.named_children:
                if d.type == "variable_declarator":
                    name = _t(d.child_by_field_name("name"))
                    val = d.child_by_field_name("value")
                    self.env[name] = self.expr(val) if val is not None else NONE
                    if val is not None and val.type == "method_invocation" and _t(val.child_by_field_name("name")) == "getWriter":
                        self.writers.add(name)
                    if val is not None and val.type == "method_invocation" and _t(val.child_by_field_name("name")) in ("getSession", "getServletContext"):
                        self.sessions.add(name)
        elif t == "expression_statement":
            for c in n.named_children:
                self.expr(c)
        elif t == "return_statement":
            for c in n.named_children:
                self.ret = merge_t(self.ret, self.expr(c).t)
        elif t == "if_statement":
            cond = n.child_by_field_name("condition")
            c = self.const(cond)
            cons, alt = n.child_by_field_name("consequence"), n.child_by_field_name("alternative")
            if c is True:
                self.block(cons)
            elif c is False:
                self.block(alt)
            else:
                self.expr(cond)
                a = self.fork(cons)
                b = self.fork(alt)
                self.env = self.join(a, b)
        elif t in ("for_statement", "while_statement", "do_statement"):
            pre = dict(self.env)
            for c in n.named_children:
                if c.type in ("local_variable_declaration",):
                    self.stmt(c)
            for _ in range(2):
                self.block(n.child_by_field_name("body"))
            self.env = self.join(pre, self.env)
        elif t == "enhanced_for_statement":
            it = self.expr(n.child_by_field_name("value"))
            self.env[_t(n.child_by_field_name("name"))] = V(dict(it.t))
            pre = dict(self.env)
            for _ in range(2):
                self.block(n.child_by_field_name("body"))
            self.env = self.join(pre, self.env)
        elif t in ("try_statement", "try_with_resources_statement"):
            res = n.child_by_field_name("resources")
            if res is not None:
                for r in res.named_children:
                    nm = r.child_by_field_name("name")
                    val = r.child_by_field_name("value")
                    if nm is not None and val is not None:
                        self.env[_t(nm)] = self.expr(val)
            pre = dict(self.env)
            self.block(n.child_by_field_name("body"))
            outs = [self.env]
            for c in n.named_children:
                if c.type == "catch_clause":
                    self.env = dict(pre)
                    self.block(c.child_by_field_name("body"))
                    outs.append(self.env)
            env = outs[0]
            for o in outs[1:]:
                env = self.join(env, o)
            self.env = env
            for c in n.named_children:
                if c.type == "finally_clause":
                    for b in c.named_children:
                        self.block(b)
        elif t in ("switch_expression", "switch_statement"):
            self.switch(n)
        elif t == "block":
            self.block(n)
        elif t == "labeled_statement" or t == "synchronized_statement":
            for c in n.named_children:
                self.block(c) if c.type == "block" else None
        elif t in ("throw_statement", "break_statement", "continue_statement", "empty_statement", "class_declaration", "assert_statement"):
            pass
        else:
            for c in n.named_children:
                if c.type.endswith("statement") or c.type == "block":
                    self.stmt(c)

    def fork(self, body):
        saved = dict(self.env)
        self.block(body)
        out, self.env = self.env, saved
        return out

    @staticmethod
    def join(a, b):
        out = {}
        for k in set(a) | set(b):
            x, y = a.get(k), b.get(k)
            out[k] = join_values(x, y) if x is not None and y is not None else (x or y)
        return out

    def switch(self, n):
        cond = n.child_by_field_name("condition")
        subj = self.const(cond)
        self.expr(cond)
        body = n.child_by_field_name("body")
        groups = [g for g in (body.named_children if body else []) if g.type == "switch_block_statement_group"]
        if subj is not None and groups:
            start = None
            for i, g in enumerate(groups):
                labels = [c for c in g.named_children if c.type == "switch_label"]
                for lab in labels:
                    ex = [c for c in lab.named_children]
                    if not ex:                                         # default
                        start = i if start is None else start
                    elif any(self.const(x) == subj for x in ex):
                        start = i
                        break
                if start == i and any(self.const(x) == subj for lab in labels for x in lab.named_children):
                    break
            if start is not None:
                for g in groups[start:]:
                    for c in g.named_children:
                        if c.type != "switch_label":
                            self.stmt(c)
                    if any(c.type == "break_statement" or c.type == "return_statement" for c in g.named_children):
                        break
                return
        outs = []
        for g in groups:
            saved = dict(self.env)
            for c in g.named_children:
                if c.type != "switch_label":
                    self.stmt(c)
            outs.append(self.env)
            self.env = saved
        for o in outs:
            self.env = self.join(self.env, o)

    # ---- constants
    def const(self, n):
        try:
            return self._const(n)
        except (ArithmeticError, TypeError, ValueError, RecursionError):
            return None

    def _const(self, n):
        if n is None:
            return None
        t = n.type
        if t == "parenthesized_expression":
            return self._const(n.named_children[0]) if n.named_children else None
        if t in ("decimal_integer_literal",):
            return int(_t(n).rstrip("lL").replace("_", ""))
        if t in ("string_literal", "character_literal"):
            s = _t(n)
            return s[1:-1].replace("\\'", "'").replace('\\"', '"') if len(s) >= 2 else None
        if t in ("true", "false"):
            return t == "true"
        if t == "identifier":
            v = self.env.get(_t(n))
            return v.const if v is not None and not v.t else None
        if t == "binary_expression":
            a, b = self._const(n.child_by_field_name("left")), self._const(n.child_by_field_name("right"))
            op = _t(n.child_by_field_name("operator"))
            if a is None or b is None:
                return None
            if op == "+" and (isinstance(a, str) or isinstance(b, str)):
                return str(a) + str(b)
            if isinstance(a, (int, bool)) and isinstance(b, (int, bool)):
                ops = {"+": lambda: a + b, "-": lambda: a - b, "*": lambda: a * b, "/": lambda: int(a / b), "%": lambda: a % b,
                       ">": lambda: a > b, "<": lambda: a < b, ">=": lambda: a >= b, "<=": lambda: a <= b, "==": lambda: a == b,
                       "!=": lambda: a != b, "&&": lambda: bool(a and b), "||": lambda: bool(a or b)}
                f = ops.get(op)
                return f() if f else None
            if op in ("==", "!=") and isinstance(a, str) and isinstance(b, str):
                return (a == b) if op == "==" else (a != b)
            return None
        if t == "unary_expression":
            a = self._const(n.child_by_field_name("operand"))
            op = _t(n.child_by_field_name("operator"))
            if a is None:
                return None
            return (not a) if op == "!" else (-a) if op == "-" else None
        if t == "cast_expression":
            return self._const(n.child_by_field_name("value"))
        if t == "method_invocation":
            name = _t(n.child_by_field_name("name"))
            obj = n.child_by_field_name("object")
            args = n.child_by_field_name("arguments").named_children
            o = self._const(obj) if obj is not None else None
            if name == "charAt" and isinstance(o, str) and len(args) == 1:
                i = self._const(args[0])
                return o[i] if isinstance(i, int) and 0 <= i < len(o) else None
            if name == "length" and isinstance(o, str) and not args:
                return len(o)
            if name == "equals" and isinstance(o, str) and len(args) == 1 and isinstance(self._const(args[0]), str):
                return o == self._const(args[0])
        return None

    # ---- expressions
    def expr(self, n) -> V:
        if n is None:
            return NONE
        c = self.const(n) if n.type in ("binary_expression", "parenthesized_expression", "unary_expression", "method_invocation", "cast_expression") else None
        if c is not None and n.type != "string_literal":
            return V(None, c)
        m = getattr(self, "x_" + n.type, None)
        if m:
            return m(n)
        return union(*[self.expr(c) for c in n.named_children])

    def x_string_literal(self, n):
        return V(None, self.const(n))

    x_character_literal = x_string_literal

    def x_decimal_integer_literal(self, n):
        return V(None, self.const(n))

    def x_identifier(self, n):
        return self.env.get(_t(n), NONE)

    def x_parenthesized_expression(self, n):
        return self.expr(n.named_children[0]) if n.named_children else NONE

    def x_cast_expression(self, n):
        return self.expr(n.child_by_field_name("value"))

    def x_binary_expression(self, n):
        return union(self.expr(n.child_by_field_name("left")), self.expr(n.child_by_field_name("right"))) if _t(n.child_by_field_name("operator")) not in (
            "==", "!=", "<", ">", "<=", ">=", "&&", "||") else NONE

    def x_ternary_expression(self, n):
        cond = n.child_by_field_name("condition")
        c = self.const(cond)
        a, b = n.child_by_field_name("consequence"), n.child_by_field_name("alternative")
        if c is True:
            return self.expr(a)
        if c is False:
            return self.expr(b)
        self.expr(cond)
        return join_values(self.expr(a), self.expr(b))

    def x_assignment_expression(self, n):
        left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
        v = self.expr(right)
        op = _t(n.child_by_field_name("operator"))
        if left.type == "identifier":
            name = _t(left)
            if op != "=":
                v = union(self.env.get(name, NONE), v)
            self.env[name] = v
        elif left.type == "array_access":
            arr, idx = left.child_by_field_name("array"), left.child_by_field_name("index")
            if arr.type == "identifier":
                nm, cur, i = _t(arr), self.env.get(_t(arr), NONE), self.const(idx)
                if cur.elems is not None and isinstance(i, int) and 0 <= i < len(cur.elems):
                    el = list(cur.elems); el[i] = v
                    self.env[nm] = V(union(*el).t, None, el)
                else:
                    self.env[nm] = V(merge_t(cur.t, v.t))
        return v

    def x_array_access(self, n):
        arr, idx = n.child_by_field_name("array"), n.child_by_field_name("index")
        base, i = self.expr(arr), self.const(idx)
        if base.elems is not None and isinstance(i, int) and 0 <= i < len(base.elems):
            return base.elems[i]
        return V(dict(base.t))

    def x_field_access(self, n):
        return V(dict(self.expr(n.child_by_field_name("object")).t))

    def x_array_initializer(self, n):
        el = [self.expr(c) for c in n.named_children]
        return V(union(*el).t, None, el)

    def x_array_creation_expression(self, n):
        init = n.child_by_field_name("value")
        return self.expr(init) if init is not None else V(None, None, None)

    def x_object_creation_expression(self, n):
        typ = _t(n.child_by_field_name("type")).split("<")[0].split(".")[-1]
        args_n = n.child_by_field_name("arguments")
        args = [self.expr(a) for a in (args_n.named_children if args_n else [])]
        if typ in MAPS and not args:
            return with_fields({})
        if typ in LISTS and not args:
            return V(None, None, [])
        if typ in PATH_NEW and args:
            self.sink("path", union(*args[:2]), n, f"new {typ}()")
            return V(dict(union(*args).t))
        if typ == "ProcessBuilder" and args:
            self.sink("cmd", union(*args), n, "new ProcessBuilder()")
            return NONE
        # a project class's constructor: summaries for constructors are not modelled; arguments flow into the object
        return V(dict(union(*args).t))

    def x_method_invocation(self, n):
        name = _t(n.child_by_field_name("name"))
        obj = n.child_by_field_name("object")
        args_n = n.child_by_field_name("arguments")
        arg_nodes = args_n.named_children if args_n else []
        args = [self.expr(a) for a in arg_nodes]
        recv = self.expr(obj) if obj is not None else NONE
        objtxt = _t(obj) if obj is not None else ""
        root = obj
        while root is not None and root.type in ("method_invocation", "field_access", "parenthesized_expression"):
            root = root.child_by_field_name("object") if root.type != "parenthesized_expression" else (root.named_children[0] if root.named_children else None)
        rootname = _t(root) if root is not None and root.type == "identifier" else ""
        everything = union(*args)

        if self.sinks(n, name, objtxt, rootname, args, recv):
            return NONE
        if name in SOURCES and (obj is None or REQ_RECV.search(objtxt) or recv.t):
            return V({("S", f"{objtxt or 'request'}.{name}()", self.m.file, n.start_point[0] + 1): frozenset()})
        kinds = sanitiser_kinds(name)
        if kinds is not None:
            return clean(union(recv, everything), kinds)
        if name in SAFE_CALLS:
            return NONE
        # containers
        if rootname in self.env or obj is not None and obj.type == "identifier":
            nm = rootname or _t(obj)
            cur = self.env.get(nm, NONE)
            if obj is not None and obj.type == "identifier":
                if cur.fields is not None:
                    keys = [self.const(a) for a in arg_nodes]
                    if name == "put" and len(args) == 2 and keys[0] is not None:
                        self.env[nm] = with_fields({**cur.fields, keys[0]: args[1]})
                        return NONE
                    if name == "get" and len(args) == 1 and keys[0] is not None:
                        return cur.fields.get(keys[0], NONE)
                    if name == "remove" and keys and keys[0] is not None:
                        f = dict(cur.fields); got = f.pop(keys[0], NONE)
                        self.env[nm] = with_fields(f)
                        return got
                    if name in ("getProperty", "getOrDefault") and keys and keys[0] is not None:
                        return cur.fields.get(keys[0], args[1] if len(args) > 1 else NONE)
                if cur.elems is not None:
                    el = list(cur.elems)
                    i = self.const(arg_nodes[0]) if arg_nodes else None
                    if name == "add" and len(args) == 1:
                        el.append(args[0]); self.env[nm] = V(union(*el).t, None, el); return NONE
                    if name == "add" and len(args) == 2 and isinstance(i, int) and 0 <= i <= len(el):
                        el.insert(i, args[1]); self.env[nm] = V(union(*el).t, None, el); return NONE
                    if name == "remove" and isinstance(i, int) and 0 <= i < len(el):
                        got = el.pop(i); self.env[nm] = V(union(*el).t, None, el); return got
                    if name == "get" and isinstance(i, int) and 0 <= i < len(el):
                        return el[i]
                    if name == "set" and len(args) == 2 and isinstance(i, int) and 0 <= i < len(el):
                        el[i] = args[1]; self.env[nm] = V(union(*el).t, None, el); return NONE
                    if name == "clear":
                        self.env[nm] = V(None, None, []); return NONE
            if name in MUTATORS and nm in self.env or (name in MUTATORS and obj is not None):
                tgt = nm if nm else None
                if tgt:
                    self.env[tgt] = V(merge_t(self.env.get(tgt, NONE).t, everything.t))
                if name in ("append", "insert", "replace", "reverse"):
                    return V(merge_t(recv.t, everything.t))             # StringBuilder methods return the builder
                return NONE
        # project methods
        cands = [m for m in self.e.methods.get(name, []) if len(m.params) == len(args)]
        local = [m for m in cands if m.file == self.m.file]
        cands = local or cands                      # a helper defined in the same file wins over same-named ones elsewhere
        if cands:
            out: dict = {}
            for m in cands:
                out = merge_t(out, self.apply(m, n, args, recv))
            return V(out)
        if re.match(r"get\w*(Parameter|Cookie|Header|QueryString)\w*$", name) and obj is not None:
            # a wrapper around the request (a class that was not scanned): by its name it hands out request data
            return V({("S", f"{objtxt}.{name}()", self.m.file, n.start_point[0] + 1): frozenset()})
        if name in ("get", "getValue", "getBytes", "toString", "trim", "substring", "split", "toLowerCase", "toUpperCase", "replace", "replaceAll",
                    "concat", "toCharArray", "decode", "encodeToString", "getParameterValue", "next", "nextElement", "readLine", "getAttribute", "intern",
                    "strip", "format", "valueOf", "join", "copyValueOf", "toArray", "iterator", "elements", "keys", "charAt", "getBytes_"):
            return V(dict(union(recv, everything).t))
        return V(dict(union(recv, everything).t)) if (recv.t or everything.t) else NONE

    def apply(self, m, call, args, recv):
        def at(i):
            return args[i] if i < len(args) else NONE
        out: dict = {}
        for lab, cleaned in m.ret.items():
            if lab[0] == "S":
                out = merge_t(out, {lab: cleaned})
            else:
                out = merge_t(out, {k: (c | cleaned) for k, c in at(lab[1]).t.items()})
        for rec in m.sinks:
            subs: dict = {}
            for lab, cleaned in rec["labels"].items():
                subs = merge_t(subs, {k: (c | cleaned) for k, c in at(lab[1]).t.items()})
            conc = {k: c for k, c in subs.items() if k[0] == "S"}
            if conc:
                self.e.emit(rec["kind"], conc, rec["file"], rec["line"], rec["desc"], [f"{self.m.file}:{call.start_point[0] + 1} calls {m.name}()"])
            par = {k: c for k, c in subs.items() if k[0] == "P"}
            if par and not any(r["kind"] == rec["kind"] and r["line"] == rec["line"] and r["file"] == rec["file"] and set(r["labels"]) == set(par) for r in self.m.sinks):
                self.m.sinks.append({**rec, "labels": par})
        return out

    def sinks(self, n, name, objtxt, rootname, args, recv) -> bool:
        a0 = args[0] if args else NONE
        low = objtxt.lower()
        if name == "exec" and args:
            self.sink("cmd", union(*[x if x.elems is None else union(*x.elems) for x in args]), n, "Runtime.exec()")
            return True
        if name == "command" and args:
            self.sink("cmd", union(*[x if x.elems is None else union(*x.elems) for x in args]), n, "ProcessBuilder.command()")
            return True
        if name in SQL_CALLS and args:
            self.sink("sql", a0, n, f"{name}() SQL text")
            return True
        if name in JDBC_TEMPLATE and args and re.search(r"jdbc|template", low):
            self.sink("sql", a0, n, f"JdbcTemplate.{name}() SQL text")
            return True
        full = f"{objtxt}.{name}"
        if full.split("(")[0].endswith(tuple(PATH_CALLS)) and args:
            self.sink("path", union(*args), n, f"{name}()")
            return True
        is_writer = (objtxt.endswith("getWriter()") or objtxt.endswith("getOutputStream()") or rootname in self.writers or objtxt in self.writers)
        if name in WRITER and is_writer and args:
            self.sink("html", union(*args), n, "the HTTP response (HTML)")
            return True
        if name in ("setAttribute", "putValue") and len(args) >= 2 and ("getsession" in low or rootname in self.sessions or objtxt in self.sessions or "session" in low):
            self.sink("trust", union(*args), n, "the session (trust boundary)")
            return True
        if name in ("search",) and len(args) >= 2 and (len(args) >= 3 or re.search(r"ctx|context|ldap|dir|idc|ads", low)):
            self.sink("ldap", union(*args[:2]), n, "LDAP search")
            return True
        if name in ("evaluate", "compile", "selectNodes", "selectSingleNode") and args and re.search(r"xp|xpath", low):
            self.sink("xpath", a0, n, f"XPath.{name}()")
            return True
        if name == "sendRedirect" and args:
            self.sink("redirect", a0, n, "sendRedirect()")
            return True
        return False


def analyse(root: str) -> list[dict]:
    if not available():
        return []
    eng = Engine()
    eng.load(root)
    return eng.run()


def scan_path(path: str, repo: str) -> list[dict]:
    from .normalize import CRITICAL_TAINT_CWE
    out = []
    for f in analyse(path):
        f = dict(f, repo=repo)
        trace = f.pop("dataflow")
        f["dataflow"], f["reachable"], f["exposure"] = True, True, "internet"
        f["dataflow_trace"] = trace
        f["taint_source"] = {"line": trace["source"]["line"], "code": trace["source"]["what"], "via": trace["steps"]}
        if f["severity"] == "high" and f["cwe"] in CRITICAL_TAINT_CWE:
            f["severity"] = "critical"
        out.append(f)
    return out
