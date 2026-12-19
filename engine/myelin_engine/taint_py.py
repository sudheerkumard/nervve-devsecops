# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Cross-function taint analysis for Python source, written for this product (no third-party analyser).

What it does
  * parses every ``.py`` file with the standard ``ast`` module and indexes every function and method in the project;
  * follows values from sources (request data, ``input()``, ``sys.argv``) through assignments, string building,
    containers and calls to sinks (command, code, SQL, path, XSS, XPath, LDAP, deserialisation, redirect, trust
    boundary, XML), across functions and files;
  * knows what neutralises each kind of sink (``shlex.quote`` for commands, ``html.escape`` for HTML, ``int()`` for
    everything, and so on), so a value is only dangerous for the sinks it has not been cleaned for;
  * folds constants and takes only the live branch of an ``if`` whose condition is decided by constants, and tracks
    list elements by position, which removes the commonest false positives of pattern rules.

How the maths works
  A value's taint is a map ``label -> set of sink kinds already neutralised``. A label is either a concrete source
  ("SRC", where it came from) or a placeholder for the caller's argument ("P", i). Where two paths meet the maps
  merge: a label present on both keeps only the cleanings both paths applied (the weaker path decides), a label on
  one path is kept as is. Each function is analysed once per round into a *summary*: which parameters reach the
  return value and which reach which sinks. A call substitutes the caller's argument taint for the placeholders, so
  taint crosses any number of calls. Summaries are recomputed until none changes (at most FIX_ROUNDS), which is the
  least fixed point of a monotone system, so recursion terminates. Method calls resolve by name (all methods with that
  name and arity), which can only add paths, never lose them.

Limits (reported, not hidden): no type inference (``obj.method`` resolves by name), no ``eval``-built names, no
decorator semantics beyond route registration, dynamic attribute access, or framework magic beyond the listed
sources. Findings are evidence of a path, not a proof of exploitability.
"""
from __future__ import annotations

import ast
import os
import re

FIX_ROUNDS = 4
SKIP = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build", "target", "site-packages", ".tox"}
ALL = "*"

SOURCE_ATTR = {"args", "form", "values", "cookies", "headers", "json", "data", "files", "GET", "POST", "COOKIES", "META", "body",
               "query_params", "path_params", "get_json", "environ_request", "stream"}
SOURCE_CALL = re.compile(r"(?i)^(?:get|read)_?(?:form|query|header|cookie|request|body|post|url)?_?param(?:eter)?s?$|^get_(?:form|query|header|cookie)_(?:value|parameter|param)$")
SOURCE_FUNCS = {"input", "raw_input"}
ROUTE_DECORATORS = {"route", "get", "post", "put", "patch", "delete", "api_route", "websocket"}

# neutralisers: callee name -> kinds it makes safe
SAFE_ALL = {"int", "float", "bool", "len", "ord", "chr", "hash", "abs", "round", "isinstance", "uuid", "UUID", "Decimal", "hexlify_int"}
SAFE_BY_NAME = {"quote": {"cmd", "html", "xpath", "ldap", "redirect"}, "shlex.quote": {"cmd"}, "escape": {"html", "xpath", "ldap"},
                "html.escape": {"html", "xpath", "ldap"}, "markupsafe.escape": {"html", "xpath", "ldap"}, "cgi.escape": {"html"},
                "bleach.clean": {"html"}, "basename": {"path"}, "secure_filename": {"path"}, "escape_filter_chars": {"ldap"},
                "escape_rdn": {"ldap"}, "escape_dn_chars": {"ldap"}, "urlencode": {"html", "redirect", "xpath", "ldap"}}
SAFE_PATTERN = re.compile(r"(?i)(?:^|[._])(?:escape|sanitiz[ez]e?|encode|clean)_?(?:for_?)?(?:html|xml|attr|attribute|js|javascript|url|output|ldap|xpath|sql|shell|cmd)|html_?(?:escape|encode|clean)")
PROPAGATE_METHODS = {"strip", "lstrip", "rstrip", "lower", "upper", "title", "capitalize", "format", "join", "split", "rsplit", "splitlines",
                     "decode", "encode", "replace", "translate", "get", "getlist", "pop", "copy", "read", "readline", "readlines", "items",
                     "values", "keys", "partition", "rpartition", "zfill", "ljust", "rjust", "center", "expandtabs", "swapcase", "casefold"}
PROPAGATE_FUNCS = {"str", "bytes", "bytearray", "list", "tuple", "set", "dict", "sorted", "reversed", "repr", "ascii", "format", "b64decode",
                   "b64encode", "urlsafe_b64decode", "unquote", "unquote_plus", "unquote_to_bytes", "loads", "dumps", "copy", "deepcopy", "join",
                   "fromhex", "unhexlify", "hexlify", "decode", "encode", "text", "Path", "PurePath", "abspath", "normpath", "realpath",
                   "expanduser", "dirname", "StringIO", "BytesIO", "Markup", "mark_safe", "Template", "enumerate", "zip", "map", "filter"}
MUTATORS = {"append", "add", "extend", "insert", "update", "set", "put", "setdefault", "appendleft", "__setitem__", "write", "writelines"}

SINK_INFO = {"cmd": ("CWE-78", "OS command injection", "high"), "code": ("CWE-94", "code injection", "high"),
             "sql": ("CWE-89", "SQL injection", "high"), "path": ("CWE-22", "path traversal", "high"),
             "html": ("CWE-79", "cross-site scripting", "medium"), "xpath": ("CWE-643", "XPath injection", "high"),
             "ldap": ("CWE-90", "LDAP injection", "high"), "deser": ("CWE-502", "unsafe deserialisation", "high"),
             "redirect": ("CWE-601", "open redirect", "medium"), "trust": ("CWE-501", "trust-boundary violation", "medium"),
             "xml": ("CWE-611", "XML external entity (XXE)", "high"),
             "otw": ("CWE-20", "untrusted data written to an industrial controller", "high")}

# industrial / IoT protocol libraries: calls that write to a controller, calls that read from the field or network, and
# callback names whose parameters carry a received message
OT_WRITE = {"write_register", "write_registers", "write_coil", "write_coils", "mask_write_register", "readwrite_registers", "write_single_register",
            "write_multiple_registers", "write_single_coil", "write_multiple_coils", "write_holding_register", "execute_write", "write_float", "write_long",
            "write_bit", "write_string", "write_registers_sync", "db_write", "write_area", "ab_write", "mb_write", "eb_write", "as_db_write",
            "as_ab_write", "as_mb_write", "as_eb_write", "write_value", "write_attribute", "write_attributes", "write_tag", "write_property",
            "set_value", "set_values", "call_method", "write_tags", "send_control", "operate", "select_before_operate", "direct_operate"}
OT_WRITE_LOOSE = re.compile(r"(?i)(plc|modbus|opc|ua_|scada|rtu|controller|serial|ser\b|bacnet|s7|snap7|can_?bus|bus|device|actuator|dnp3|iec)")
OT_READ = {"read_holding_registers", "read_input_registers", "read_coils", "read_discrete_inputs", "read_registers", "read_register", "read_float",
           "read_long", "read_bit", "read_string", "db_read", "read_area", "ab_read", "mb_read", "eb_read", "as_db_read", "read_tag", "read_tags",
           "read_value", "get_value", "get_values", "read_attribute", "read_property", "read_input", "read_holding", "read_frame", "recv", "recvfrom",
           "recv_into", "recvmsg", "recv_exactly", "receive_message"}
OT_HANDLERS = {"on_message", "on_data", "on_receive", "on_packet", "on_frame", "on_publish_received", "handle_message", "message_handler",
               "datagram_received", "data_received", "handle_packet", "handle_frame", "on_mqtt_message", "on_ws_message", "on_modbus_request"}


# ------------------------------------------------------------------------------------------------------ values
class V:
    """A tracked value: taint labels, an optional constant, optional element list."""
    __slots__ = ("t", "const", "elems", "fields")

    def __init__(self, t=None, const=None, elems=None, fields=None):
        self.t = t or {}
        self.const = const
        self.elems = elems
        self.fields = fields                  # a mapping with constant keys: key -> V

    @property
    def tainted(self):
        return bool(self.t)


NONE = V()


def merge_t(a: dict, b: dict) -> dict:
    out = dict(a)
    for k, v in b.items():
        out[k] = (out[k] & v) if k in out else v
    return out


def union(*vs: V) -> V:
    t: dict = {}
    for v in vs:
        if v and v.t:
            t = merge_t(t, v.t)
    return V(t)


def clean(v: V, kinds) -> V:
    k = frozenset(kinds)
    return V({lab: (c | k) for lab, c in v.t.items()})


def join_values(a: V, b: V) -> V:
    t = merge_t(a.t, b.t)
    const = a.const if a.const is not None and a.const == b.const else None
    elems = None
    if a.elems is not None and b.elems is not None and len(a.elems) == len(b.elems):
        elems = [join_values(x, y) for x, y in zip(a.elems, b.elems)]
    fields = None
    if a.fields is not None and b.fields is not None:
        fields = {k: join_values(a.fields.get(k, NONE), b.fields.get(k, NONE)) for k in set(a.fields) | set(b.fields)}
    return V(t, const, elems, fields)


def with_fields(fields: dict) -> V:
    return V(union(*fields.values()).t if fields else {}, None, None, fields)


class Fn:
    def __init__(self, node, file, cls=None):
        self.node, self.file, self.cls = node, file, cls
        a = node.args
        self.params = [x.arg for x in a.posonlyargs + a.args] + [x.arg for x in a.kwonlyargs]
        self.params = [p for p in self.params if p not in ("self", "cls")] if cls else self.params
        self.name = node.name
        self.route = any(_deco_name(d) in ROUTE_DECORATORS for d in node.decorator_list)
        self.ret: dict = {}                       # labels reaching the return value
        self.sinks: list[dict] = []                # {kind, labels, file, line, desc}


def _deco_name(d):
    d = d.func if isinstance(d, ast.Call) else d
    return d.attr if isinstance(d, ast.Attribute) else d.id if isinstance(d, ast.Name) else ""


def _dotted(n) -> str:
    if isinstance(n, ast.Name):
        return n.id
    if isinstance(n, ast.Attribute):
        b = _dotted(n.value)
        return f"{b}.{n.attr}" if b else n.attr
    return ""


def _root(n):
    while isinstance(n, (ast.Attribute, ast.Subscript, ast.Call)):
        n = n.func if isinstance(n, ast.Call) else n.value
    return n.id if isinstance(n, ast.Name) else None


class Engine:
    def __init__(self):
        self.fns: dict[str, list[Fn]] = {}
        self.all: list[Fn] = []
        self.findings: dict[tuple, dict] = {}
        self.stats = {"files": 0, "functions": 0, "errors": 0}

    # ---- loading
    def load(self, root: str, max_files: int = 5000):
        n = 0
        for d, dirs, files in os.walk(root):
            dirs[:] = [x for x in dirs if x not in SKIP]
            for fn in files:
                if not fn.endswith(".py"):
                    continue
                n += 1
                if n > max_files:
                    return
                p = os.path.join(d, fn)
                try:
                    with open(p, encoding="utf-8", errors="replace") as fh:
                        tree = ast.parse(fh.read())
                except (OSError, SyntaxError, ValueError, RecursionError):
                    self.stats["errors"] += 1
                    continue
                self.stats["files"] += 1
                rel = os.path.relpath(p, root).replace("\\", "/")
                self._index(tree, rel)

    def _index(self, tree, rel):
        def visit(body, cls=None):
            for node in body:
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    f = Fn(node, rel, cls)
                    self.all.append(f)
                    self.fns.setdefault(f.name, []).append(f)
                    visit(node.body, cls)                       # nested functions
                elif isinstance(node, ast.ClassDef):
                    visit(node.body, node.name)
        visit(tree.body)
        self.stats["functions"] = len(self.all)

    # ---- running
    def run(self) -> list[dict]:
        for _ in range(FIX_ROUNDS):
            before = [(len(f.ret), len(f.sinks), tuple(sorted(map(str, f.ret)))) for f in self.all]
            for f in self.all:
                _Analyzer(self, f).run()
            if before == [(len(f.ret), len(f.sinks), tuple(sorted(map(str, f.ret)))) for f in self.all]:
                break
        return list(self.findings.values())

    def emit(self, fn: Fn, kind: str, labels: dict, file: str, line: int, desc: str, trail: list):
        for lab, cleaned in labels.items():
            if lab[0] != "S" or kind in cleaned or ALL in cleaned:
                continue
            key = (file, line, kind)
            if key in self.findings:
                continue
            cwe, name, sev = SINK_INFO[kind]
            _, src_desc, sfile, sline = lab
            self.findings[key] = {
                "engine": "sast", "rule_id": f"nervve.taint.python.{kind}", "source_tool": "myelin-taint", "file": file, "line": line,
                "cwe": cwe, "severity": sev, "title": f"Untrusted input reaches {desc} ({name})", "confidence": None,
                "dataflow": {"source": {"file": sfile, "line": sline, "what": src_desc}, "steps": trail[:8],
                             "sink": {"file": file, "line": line, "what": desc}},
                "evidence": f"{src_desc} ({sfile}:{sline}) -> {desc} ({file}:{line})"
                            + (f" through {len(trail)} call(s)" if trail else ""),
                "remediation": {"cmd": "Pass the command as a list without a shell and validate or quote every argument.",
                                "code": "Do not evaluate input. Parse it with json.loads or ast.literal_eval.",
                                "sql": "Use parameterised queries; never build SQL from input.",
                                "path": "Resolve the path and check it stays inside the intended directory; use secure_filename or a fixed name.",
                                "html": "Escape the value with html.escape or render it through an auto-escaping template.",
                                "xpath": "Use XPath variables or escape quotes in the value.", "ldap": "Escape the value with ldap.filter.escape_filter_chars.",
                                "deser": "Never unpickle or unsafe-load untrusted data; use JSON.",
                                "redirect": "Allow only relative paths or a list of trusted hosts.",
                                "trust": "Validate data before storing it in the session.",
                                "xml": "Use defusedxml or disable entity resolution.",
                    "otw": "Validate range, type and authorisation before writing to a controller."}[kind]}


class _Analyzer:
    def __init__(self, eng: Engine, fn: Fn):
        self.e, self.fn = eng, fn
        self.env: dict[str, V] = {p: V({("P", i): frozenset()}) for i, p in enumerate(fn.params)}
        self.ret: dict = {}
        self.origin: dict[str, set] = {}
        if fn.name.lower() in OT_HANDLERS:
            for p in fn.params:
                self.env[p] = V({("S", f"received message ('{p}' of {fn.name}())", fn.file, getattr(fn.node, "lineno", 0)): frozenset()})
        self.xxe_feature = any(isinstance(c, ast.Call) and isinstance(c.func, ast.Attribute) and c.func.attr == "setFeature" and len(c.args) == 2
                               and "external" in _dotted(c.args[0]) and isinstance(c.args[1], ast.Constant) and c.args[1].value is True
                               for c in ast.walk(fn.node))

    def run(self):
        self.block(self.fn.node.body)
        self.fn.ret = self.ret

    # ---- recording sinks
    def sink(self, kind, v: V, node, desc):
        self.hit = kind
        if not v.t:
            return
        line = getattr(node, "lineno", 0)
        concrete = {k: c for k, c in v.t.items() if k[0] == "S"}
        if concrete:
            self.e.emit(self.fn, kind, concrete, self.fn.file, line, desc, [])
        params = {k: c for k, c in v.t.items() if k[0] == "P"}
        if params:
            rec = {"kind": kind, "labels": params, "file": self.fn.file, "line": line, "desc": desc}
            if not any(r["kind"] == kind and r["line"] == line and r["file"] == self.fn.file and set(r["labels"]) == set(params) for r in self.fn.sinks):
                self.fn.sinks.append(rec)

    # ---- statements
    def block(self, body):
        for s in body:
            self.stmt(s)

    def stmt(self, s):
        if isinstance(s, ast.Assign):
            v = self.expr(s.value)
            for t in s.targets:
                self.assign(t, v)
                if isinstance(t, ast.Name):
                    self.origin[t.id] = {x.id for x in ast.walk(s.value) if isinstance(x, ast.Name) and x.id != t.id and x.id in self.env and self.env[x.id].t}
        elif isinstance(s, ast.AugAssign):
            cur = self.expr(s.target) if isinstance(s.target, (ast.Name, ast.Attribute, ast.Subscript)) else NONE
            self.assign(s.target, union(cur, self.expr(s.value)))
        elif isinstance(s, ast.AnnAssign) and s.value is not None:
            self.assign(s.target, self.expr(s.value))
        elif isinstance(s, ast.Expr):
            self.expr(s.value)
        elif isinstance(s, ast.Return):
            v = self.expr(s.value) if s.value else NONE
            self.ret = merge_t(self.ret, v.t)
            if self.fn.route and v.t:
                self.sink("html", v, s, "an HTTP response body")
        elif isinstance(s, ast.If):
            if self.exits(s.body) and not s.orelse:
                self.validate(s.test)
            c = self.const(s.test)
            if c is True:
                self.block(s.body)
            elif c is False:
                self.block(s.orelse)
            else:
                self.expr(s.test)
                a = self.fork(s.body)
                b = self.fork(s.orelse)
                if self.dead(s.body) and not self.dead(s.orelse):
                    self.env = b                                     # the branch that returned does not flow on
                elif self.dead(s.orelse) and not self.dead(s.body):
                    self.env = a
                else:
                    self.env = self.join_envs(a, b)
        elif isinstance(s, (ast.For, ast.AsyncFor)):
            it = self.expr(s.iter)
            self.assign(s.target, V(dict(it.t)))
            pre = dict(self.env)
            for _ in range(2):
                self.block(s.body)
            self.env = self.join_envs(pre, self.env)
            self.block(s.orelse)
        elif isinstance(s, ast.While):
            pre = dict(self.env)
            for _ in range(2):
                self.block(s.body)
            self.env = self.join_envs(pre, self.env)
        elif isinstance(s, (ast.With, ast.AsyncWith)):
            for item in s.items:
                v = self.expr(item.context_expr)
                if item.optional_vars is not None:
                    self.assign(item.optional_vars, v)
            self.block(s.body)
        elif isinstance(s, ast.Try):
            pre = dict(self.env)
            self.block(s.body)
            outs = [self.env]
            for h in s.handlers:
                self.env = dict(pre)
                if h.name:
                    self.env[h.name] = NONE
                self.block(h.body)
                if not self.dead(h.body):
                    outs.append(self.env)                            # a handler that returns does not flow on
            env = outs[0]
            for o in outs[1:]:
                env = self.join_envs(env, o)
            self.env = env
            self.block(s.orelse)
            self.block(s.finalbody)
        elif isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            pass                                                       # analysed as their own functions
        elif isinstance(s, ast.Delete):
            for t in s.targets:
                if isinstance(t, ast.Name):
                    self.env.pop(t.id, None)
        elif isinstance(s, ast.Match):
            self.expr(s.subject)
            subj = self.const(s.subject)
            if subj is not None:
                for c in s.cases:
                    verdict = self.case_matches(c.pattern, subj)
                    if verdict is not False and c.guard is None:
                        self.block(c.body)
                        return
                    if verdict is not False:
                        break
            outs = []
            for c in s.cases:
                saved = dict(self.env)
                self.block(c.body)
                outs.append(self.env)
                self.env = saved
            for o in outs:
                self.env = self.join_envs(self.env, o)

    @staticmethod
    def exits(body) -> bool:
        return bool(body) and isinstance(body[-1], (ast.Return, ast.Raise, ast.Continue, ast.Break))

    @staticmethod
    def dead(body) -> bool:
        """The block ends in return or raise, so its state never reaches the code after it (break and continue do)."""
        return bool(body) and isinstance(body[-1], (ast.Return, ast.Raise))

    def validate(self, test):
        """``if <check on v>: return`` makes v validated for what follows (a guard clause). Only checks that really
        constrain the value count: a whitelist, a character class or a full-match pattern clean it for every sink; a
        prefix/suffix test cleans it for code evaluation and redirects."""
        def names(n):
            out = [x.id for x in ast.walk(n) if isinstance(x, ast.Name)]
            for x in list(out):
                out += list(self.origin.get(x, ()))                # a check on url = urlparse(bar) also validates bar
            return out
        for c in ast.walk(test):
            if isinstance(c, ast.Call) and isinstance(c.func, ast.Attribute) and isinstance(c.func.value, ast.Name):
                kinds = ({ALL} if c.func.attr in ("isalnum", "isdigit", "isalpha", "isnumeric", "isdecimal", "isidentifier", "fullmatch")
                         else {"code", "redirect"} if c.func.attr in ("startswith", "endswith") else None)
                if kinds and c.func.value.id in self.env and self.env[c.func.value.id].t:
                    self.env[c.func.value.id] = clean(self.env[c.func.value.id], kinds)
            if isinstance(c, ast.Compare) and len(c.ops) == 1 and isinstance(c.ops[0], ast.In) and isinstance(c.left, ast.Constant) \
                    and isinstance(c.left.value, str) and isinstance(c.comparators[0], ast.Name):
                lit, nm = c.left.value, c.comparators[0].id        # "../" in value: the branch that rejects it
                kinds = ({"path"} if lit in ("..", "../", "..\\", "/", "\\") else {"xpath", "ldap"} if lit in ("'", '"') else set())
                if kinds and nm in self.env and self.env[nm].t:
                    self.env[nm] = clean(self.env[nm], kinds)
            if isinstance(c, ast.Compare) and len(c.ops) == 1 and isinstance(c.ops[0], (ast.In, ast.NotIn)) and isinstance(c.comparators[0], (ast.List, ast.Tuple, ast.Set)):
                if all(isinstance(e, ast.Constant) for e in c.comparators[0].elts):
                    for nm in names(c.left):
                        if nm in self.env and self.env[nm].t:
                            self.env[nm] = clean(self.env[nm], {ALL})

    def case_matches(self, pat, subj):
        """True / False when a ``case`` pattern certainly does / does not match a constant, None when unknown."""
        if isinstance(pat, ast.MatchValue):
            v = self.const(pat.value)
            return None if v is None else v == subj
        if isinstance(pat, ast.MatchOr):
            rs = [self.case_matches(p, subj) for p in pat.patterns]
            return True if any(r is True for r in rs) else (False if all(r is False for r in rs) else None)
        if isinstance(pat, ast.MatchAs) and pat.pattern is None:
            return True
        return None

    def fork(self, body):
        saved = dict(self.env)
        self.block(body)
        out, self.env = self.env, saved
        return out

    @staticmethod
    def join_envs(a, b):
        out = {}
        for k in set(a) | set(b):
            x, y = a.get(k), b.get(k)
            out[k] = join_values(x, y) if x is not None and y is not None else (x or y)
        return out

    def assign(self, target, v: V):
        if isinstance(target, ast.Name):
            self.env[target.id] = v
        elif isinstance(target, (ast.Tuple, ast.List)):
            for i, t in enumerate(target.elts):
                el = v.elems[i] if v.elems is not None and i < len(v.elems) and not any(isinstance(x, ast.Starred) for x in target.elts) else V(dict(v.t))
                self.assign(t, el)
        elif isinstance(target, ast.Subscript):
            if _dotted(target.value).split(".")[-1] == "session":
                self.sink("trust", union(v, self.expr(target.slice)), target, "the session (trust boundary)")
            if isinstance(target.value, ast.Name) and target.value.id in self.env:
                cur = self.env[target.value.id]
                idx = self.const(target.slice)
                if cur.fields is not None and idx is not None:
                    self.env[target.value.id] = with_fields({**cur.fields, idx: v})
                    return
                if cur.elems is not None and isinstance(idx, int) and -len(cur.elems) <= idx < len(cur.elems):
                    el = list(cur.elems); el[idx] = v
                    self.env[target.value.id] = V(union(*el).t, None, el)
                else:
                    self.env[target.value.id] = V(merge_t(cur.t, v.t))
            elif isinstance(target.value, ast.Name):
                self.env[target.value.id] = V(dict(v.t))
        elif isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name):
            key = f"{target.value.id}.{target.attr}"
            self.env[key] = v
        elif isinstance(target, ast.Starred):
            self.assign(target.value, v)

    # ---- constants
    def const(self, n):
        """The constant value of an expression, or None (a plain None is represented by the sentinel string)."""
        try:
            return self._const(n)
        except (ArithmeticError, TypeError, ValueError, RecursionError):
            return None

    def _const(self, n):
        if isinstance(n, ast.Constant):
            return n.value if n.value is not None else None
        if isinstance(n, ast.Name):
            v = self.env.get(n.id)
            return v.const if v is not None and not v.t else None
        if isinstance(n, ast.BinOp):
            a, b = self._const(n.left), self._const(n.right)
            if isinstance(a, (int, float)) and isinstance(b, (int, float)) and not isinstance(a, bool):
                ops = {ast.Add: lambda: a + b, ast.Sub: lambda: a - b, ast.Mult: lambda: a * b, ast.FloorDiv: lambda: a // b,
                       ast.Mod: lambda: a % b, ast.Div: lambda: a / b}
                f = ops.get(type(n.op))
                return f() if f else None
        if isinstance(n, ast.UnaryOp):
            a = self._const(n.operand)
            if isinstance(n.op, ast.Not) and a is not None:
                return not a
            if isinstance(n.op, ast.USub) and isinstance(a, (int, float)):
                return -a
        if isinstance(n, ast.Compare) and len(n.ops) == 1:
            a, b = self._const(n.left), self._const(n.comparators[0])
            if a is None or b is None:
                return None
            ops = {ast.Gt: lambda: a > b, ast.Lt: lambda: a < b, ast.GtE: lambda: a >= b, ast.LtE: lambda: a <= b,
                   ast.Eq: lambda: a == b, ast.NotEq: lambda: a != b}
            f = ops.get(type(n.ops[0]))
            return f() if f else None
        if isinstance(n, ast.Subscript):
            base, idx = self._const(n.value), self._const(n.slice)
            if isinstance(base, str) and isinstance(idx, int) and -len(base) <= idx < len(base):
                return base[idx]
        if isinstance(n, ast.BoolOp):
            vals = [self._const(x) for x in n.values]
            if all(v is not None for v in vals):
                return all(vals) if isinstance(n.op, ast.And) else any(vals)
        return None

    # ---- expressions
    def expr(self, n) -> V:
        if n is None:
            return NONE
        m = getattr(self, "x_" + type(n).__name__, None)
        if m:
            return m(n)
        return union(*[self.expr(c) for c in ast.iter_child_nodes(n) if isinstance(c, ast.expr)])

    def x_Constant(self, n):
        return V(None, n.value) if isinstance(n.value, (int, float, str, bool)) else NONE

    def x_Name(self, n):
        return self.env.get(n.id, NONE)

    def x_Attribute(self, n):
        d = _dotted(n)
        if d in self.env:
            return self.env[d]
        if _root(n) == "request" and n.attr in SOURCE_ATTR | {"user_agent", "referrer", "url", "full_path", "query_string"}:
            return self.src(n, f"request.{n.attr}")
        b = self.expr(n.value)
        if _root(n) == "request" and isinstance(n.value, ast.Attribute) and n.value.attr in SOURCE_ATTR:
            return b
        return V(dict(b.t)) if b.t else NONE

    def src(self, n, what):
        return V({("S", what, self.fn.file, getattr(n, "lineno", 0)): frozenset()})

    def x_Subscript(self, n):
        c = self.const(n)
        if c is not None:
            return V(None, c)
        base = self.expr(n.value)
        if _root(n) == "request" and not base.t and isinstance(n.value, ast.Attribute) and n.value.attr in SOURCE_ATTR:
            base = self.src(n, f"request.{n.value.attr}")
        if base.fields is not None:
            k = self.const(n.slice)
            if k is not None:
                return base.fields.get(k, NONE)
        if base.elems is not None:
            idx = self.const(n.slice)
            if isinstance(idx, int) and -len(base.elems) <= idx < len(base.elems):
                return base.elems[idx]
        self.expr(n.slice)
        return V(dict(base.t))

    def x_JoinedStr(self, n):
        return union(*[self.expr(v.value) for v in n.values if isinstance(v, ast.FormattedValue)])

    def x_BinOp(self, n):
        c = self.const(n)
        if c is not None:
            return V(None, c)
        a, b = self.expr(n.left), self.expr(n.right)
        if isinstance(n.op, ast.Add) and a.elems is not None and b.elems is not None:
            el = a.elems + b.elems
            return V(union(*el).t, None, el)
        r = union(a, b)
        if isinstance(n.op, ast.Add) and isinstance(a.const, str) and isinstance(b.const, str):
            r.const = a.const + b.const
        return r

    def x_IfExp(self, n):
        c = self.const(n.test)
        if c is True:
            return self.expr(n.body)
        if c is False:
            return self.expr(n.orelse)
        self.expr(n.test)
        return join_values(self.expr(n.body), self.expr(n.orelse))

    def x_BoolOp(self, n):
        return union(*[self.expr(v) for v in n.values])

    def x_Compare(self, n):
        c = self.const(n)
        for x in [n.left, *n.comparators]:
            self.expr(x)
        return V(None, c) if c is not None else NONE                  # a comparison yields a boolean, not the value

    def x_UnaryOp(self, n):
        c = self.const(n)
        v = self.expr(n.operand)
        return V(None, c) if c is not None else (NONE if isinstance(n.op, ast.Not) else v)

    def x_List(self, n):
        el = [self.expr(e) for e in n.elts]
        return V(union(*el).t, None, el if not any(isinstance(e, ast.Starred) for e in n.elts) else None)

    x_Tuple = x_List

    def x_Set(self, n):
        return union(*[self.expr(e) for e in n.elts])

    def x_Dict(self, n):
        if all(k is not None and self.const(k) is not None for k in n.keys):
            return with_fields({self.const(k): self.expr(v) for k, v in zip(n.keys, n.values)})
        return union(*[self.expr(v) for v in n.values if v is not None], *[self.expr(k) for k in n.keys if k is not None])

    def x_Starred(self, n):
        return self.expr(n.value)

    def x_ListComp(self, n):
        saved = dict(self.env)
        for g in n.generators:
            self.assign(g.target, V(dict(self.expr(g.iter).t)))
        r = self.expr(n.elt)
        self.env = saved
        return V(dict(r.t))

    x_SetComp = x_GeneratorExp = x_ListComp

    def x_DictComp(self, n):
        saved = dict(self.env)
        for g in n.generators:
            self.assign(g.target, V(dict(self.expr(g.iter).t)))
        r = union(self.expr(n.key), self.expr(n.value))
        self.env = saved
        return r

    def x_Lambda(self, n):
        return NONE

    def x_Await(self, n):
        return self.expr(n.value)

    # ---- calls
    def x_Call(self, n):
        name = _dotted(n.func)
        short = name.rsplit(".", 1)[-1]
        args = [self.expr(a) for a in n.args]
        kw = {k.arg: self.expr(k.value) for k in n.keywords if k.arg}
        for k in n.keywords:
            if k.arg is None:
                kw["**"] = self.expr(k.value)
        everything = union(*args, *kw.values())
        recv = self.expr(n.func.value) if isinstance(n.func, ast.Attribute) else NONE
        self.check_sinks(n, name, short, args, kw, recv)
        if self.hit in ("cmd", "code", "sql", "path", "xpath", "ldap", "redirect", "otw"):
            return NONE                                           # the result of running or opening it is not the input

        # sources
        if short in SOURCE_FUNCS and "." not in name or name in ("sys.stdin.read", "sys.stdin.readline"):
            return self.src(n, f"{name}()")
        if isinstance(n.func, ast.Attribute) and _root(n.func) == "request" and short not in ("get_data", "get_json") and not recv.t:
            pass
        if isinstance(n.func, ast.Attribute) and short in ("get_data", "get_json") and _root(n.func) == "request":
            return self.src(n, f"request.{short}()")
        if isinstance(n.func, ast.Attribute) and _root(n.func) == "request" and recv.t:
            return V(dict(recv.t))
        if SOURCE_CALL.match(short) and (recv.t or short.startswith("get_")):
            return self.src(n, f"{short}()")

        if isinstance(n.func, ast.Attribute) and short in OT_READ and not n.args[:1] == [] or (isinstance(n.func, ast.Attribute) and short in ("recv", "recvfrom", "recv_into", "recvmsg", "read_holding_registers", "read_input_registers", "read_coils", "read_discrete_inputs", "db_read", "read_area", "read_value", "get_value")):
            return self.src(n, f"{name}() (data from the network or field device)")

        # neutralisers
        if short in SAFE_ALL:
            return V(None)
        kinds = SAFE_BY_NAME.get(name) or SAFE_BY_NAME.get(short)
        if kinds is not None:
            return clean(everything if not recv.t else union(recv, everything), kinds)
        if SAFE_PATTERN.search(name):
            return clean(union(recv, everything), {ALL})
        if short == "replace" and recv.t and len(n.args) >= 2 and self.const(n.args[0]) in ("'", '"', "<", ">", "&", "..", "/"):
            return clean(recv, {"xpath", "ldap", "html"} if self.const(n.args[0]) in ("'", '"', "<", ">", "&") else {"path"})

        if short in ("ConfigParser", "RawConfigParser", "SafeConfigParser", "OrderedDict", "defaultdict") and not args:
            return with_fields({})
        if isinstance(n.func, ast.Attribute) and isinstance(n.func.value, ast.Name) and self.env.get(n.func.value.id, NONE).fields is not None:
            cur = self.env[n.func.value.id]
            keys = [self.const(a) for a in n.args]
            if short == "set" and len(args) == 3 and None not in keys[:2]:
                self.env[n.func.value.id] = with_fields({**cur.fields, (keys[0], keys[1]): args[2]})
                return NONE
            if short == "get" and len(args) >= 2 and None not in keys[:2] and (keys[0], keys[1]) in cur.fields | {} or short == "get" and len(args) >= 2 and None not in keys[:2] and not cur.t:
                return cur.fields.get((keys[0], keys[1]), NONE)
            if short in ("get", "setdefault") and len(args) >= 1 and keys[0] is not None and len(args) < 3:
                return cur.fields.get(keys[0], args[1] if len(args) > 1 else NONE)
            if short == "add_section":
                return NONE
        # container mutation: x.append(v), cfg.set(a, b, v) taint the receiver
        if isinstance(n.func, ast.Attribute) and short in MUTATORS and isinstance(n.func.value, ast.Name):
            cur = self.env.get(n.func.value.id, NONE)
            if short in ("append", "appendleft", "add") and cur.elems is not None and len(args) == 1:
                el = cur.elems + [args[0]]
                self.env[n.func.value.id] = V(union(*el).t, None, el)
            elif short == "insert" and cur.elems is not None and len(args) == 2 and isinstance(self.const(n.args[0]), int):
                el = list(cur.elems); el.insert(self.const(n.args[0]), args[1])
                self.env[n.func.value.id] = V(union(*el).t, None, el)
            elif short == "extend" and cur.elems is not None and args and args[0].elems is not None:
                el = cur.elems + args[0].elems
                self.env[n.func.value.id] = V(union(*el).t, None, el)
            else:
                self.env[n.func.value.id] = V(merge_t(cur.t, everything.t))
            return NONE
        if isinstance(n.func, ast.Attribute) and short in ("remove", "pop", "clear") and isinstance(n.func.value, ast.Name):
            cur = self.env.get(n.func.value.id, NONE)
            if cur.elems is not None:
                el = list(cur.elems)
                idx = self.const(n.args[0]) if n.args else -1
                if short == "pop" and isinstance(idx, int) and -len(el) <= idx < len(el):
                    popped = el.pop(idx)
                    self.env[n.func.value.id] = V(union(*el).t, None, el)
                    return popped
                if short == "pop":
                    return V(dict(cur.t))
                if short == "clear":
                    self.env[n.func.value.id] = V(None, None, [])
                    return NONE
                if short == "remove":
                    val = self.const(n.args[0]) if n.args else None
                    for i, e in enumerate(el):
                        if val is not None and e.const == val and not e.t:
                            el.pop(i)
                            break
                    self.env[n.func.value.id] = V(union(*el).t, None, el)
                    return NONE
            return V(dict(cur.t))

        # project functions: use their summaries
        cands = [f for f in self.e.fns.get(short, []) if self.arity_ok(f, len(n.args), kw)]
        if cands and not (short in PROPAGATE_FUNCS and "." in name and _root(n.func) in {"os", "base64", "urllib", "json", "re", "str"}):
            out: dict = {}
            for f in cands:
                out = merge_t(out, self.apply(f, n, args, kw, recv))
            return V(out)

        # unknown or library call: taint flows from receiver and arguments to the result
        if short in PROPAGATE_METHODS or short in PROPAGATE_FUNCS:
            r = union(recv, everything)
            if short in ("get", "getlist", "pop") and recv.elems is not None:
                r = V(dict(recv.t))
            if short in ("join",) and isinstance(n.func, ast.Attribute):
                r = union(recv, *[V(dict(a.t)) for a in args])
            return V(dict(r.t))
        return V(dict(union(recv, everything).t)) if (recv.t or everything.t) else NONE

    @staticmethod
    def arity_ok(f: Fn, npos: int, kw: dict) -> bool:
        a = f.node.args
        return npos <= len(f.params) or a.vararg is not None

    def apply(self, f: Fn, call, args, kw, recv) -> dict:
        """Substitute this call's argument taint for the callee summary's placeholders."""
        def arg_taint(i):
            if i < len(args):
                return args[i]
            name = f.params[i] if i < len(f.params) else None
            return kw.get(name, NONE)
        out: dict = {}
        for lab, cleaned in f.ret.items():
            if lab[0] == "S":
                out = merge_t(out, {lab: cleaned})
            else:
                t = arg_taint(lab[1]).t
                out = merge_t(out, {k: (c | cleaned) for k, c in t.items()})
        for rec in f.sinks:
            subs: dict = {}
            for lab, cleaned in rec["labels"].items():
                t = arg_taint(lab[1]).t
                subs = merge_t(subs, {k: (c | cleaned) for k, c in t.items()})
            if not subs:
                continue
            concrete = {k: c for k, c in subs.items() if k[0] == "S"}
            if concrete:
                self.e.emit(f, rec["kind"], concrete, rec["file"], rec["line"], rec["desc"],
                            [f"{self.fn.file}:{getattr(call, 'lineno', 0)} calls {f.name}()"])
            params = {k: c for k, c in subs.items() if k[0] == "P"}
            if params:
                new = {"kind": rec["kind"], "labels": params, "file": rec["file"], "line": rec["line"], "desc": rec["desc"]}
                if not any(r["kind"] == new["kind"] and r["line"] == new["line"] and r["file"] == new["file"] and set(r["labels"]) == set(params)
                           for r in self.fn.sinks):
                    self.fn.sinks.append(new)
        return out

    # ---- sink table
    def check_sinks(self, n, name, short, args, kw, recv):
        self.hit = None
        a0 = args[0] if args else NONE

        def kws(*names):
            return [kw[x] for x in names if x in kw]
        shell = any(k.arg == "shell" and isinstance(k.value, ast.Constant) and k.value.value for k in n.keywords)
        if name in ("os.system", "os.popen", "commands.getoutput", "subprocess.getoutput", "subprocess.getstatusoutput", "os.popen2", "os.popen3"):
            self.sink("cmd", union(a0, *kws("command", "cmd")), n, f"{name}()")
        elif name.startswith(("subprocess.", "sp.")) and short in ("run", "call", "check_output", "check_call", "Popen", "getoutput"):
            marks = [i for i, e in enumerate(a0.elems or []) if e.const in ("-c", "/c", "-Command", "-command", "/k")]
            if marks and not shell:                                        # ["sh", "-c", <string>]: the string is a shell command
                self.sink("cmd", union(*a0.elems[marks[0] + 1:]), n, f"{name}() running a shell with -c")
            elif shell or (args and isinstance(n.args[0], (ast.Constant, ast.JoinedStr, ast.BinOp)) and not isinstance(n.args[0], ast.List)):
                self.sink("cmd", union(a0, *kws("args", "cmd")), n, f"{name}()" + (" with shell=True" if shell else ""))
        elif name in ("os.execl", "os.execv", "os.execvp", "os.execlp", "os.spawnl", "os.spawnlp", "os.startfile"):
            self.sink("cmd", union(*args), n, f"{name}()")
        elif short in ("eval", "exec", "compile") and "." not in name or name in ("builtins.eval", "builtins.exec", "__import__", "importlib.import_module"):
            self.sink("code", a0, n, f"{name}()")
        elif short in ("execute", "executemany", "executescript", "raw", "mogrify") and isinstance(n.func, ast.Attribute):
            self.sink("sql", a0, n, f"{name}() query string")
        elif name in ("sqlalchemy.text", "text") and isinstance(n.func, (ast.Name, ast.Attribute)) and name in ("sqlalchemy.text",):
            self.sink("sql", a0, n, "sqlalchemy.text()")
        elif name in ("open", "io.open", "codecs.open", "os.open", "os.remove", "os.unlink", "os.rmdir", "os.listdir", "os.mkdir", "os.makedirs",
                      "os.rename", "os.stat", "os.chdir", "shutil.copy", "shutil.copyfile", "shutil.move", "shutil.rmtree", "os.walk", "os.scandir",
                      "send_file", "flask.send_file", "send_from_directory", "flask.send_from_directory", "FileResponse", "pathlib.Path.open",
                      "os.path.isfile", "os.path.exists", "os.path.isdir", "os.path.getsize", "tarfile.open", "zipfile.ZipFile", "gzip.open"):
            self.sink("path", union(*args[:2]) if name in ("send_from_directory", "flask.send_from_directory") else a0, n, f"{name}()")
        elif isinstance(n.func, ast.Attribute) and short in ("read_text", "read_bytes", "write_text", "write_bytes", "unlink", "rmdir") and recv.t:
            self.sink("path", recv, n, f"Path.{short}()")
        elif short in ("xpath", "XPath", "find", "findall", "iterfind", "findtext") and isinstance(n.func, ast.Attribute) and (short in ("xpath", "XPath") or "etree" in name.lower() or "root" in name.lower() or "tree" in name.lower()):
            self.sink("xpath", a0, n, f"{name}()")
        elif name in ("lxml.etree.XPath", "etree.XPath", "XPath"):
            self.sink("xpath", a0, n, f"{name}()")
        elif short in ("search_s", "search_st", "search_ext", "search_ext_s", "search", "modify_s") and ("ldap" in name.lower() or "conn" in name.lower() or "l." in name):
            self.sink("ldap", union(*args, *kw.values()), n, f"{name}()")
        elif name in ("pickle.loads", "pickle.load", "cPickle.loads", "cPickle.load", "marshal.loads", "marshal.load", "dill.loads", "dill.load",
                      "jsonpickle.decode", "shelve.open", "pandas.read_pickle", "torch.load", "yaml.load", "yaml.unsafe_load", "yaml.full_load"):
            safe = name == "yaml.load" and any(k.arg == "Loader" and "Safe" in _dotted(k.value) for k in n.keywords)
            if not safe:
                self.sink("deser", a0, n, f"{name}()")
        elif name in ("redirect", "flask.redirect", "HttpResponseRedirect", "RedirectResponse", "starlette.responses.RedirectResponse"):
            self.sink("redirect", a0, n, f"{name}()")
        elif name in ("lxml.etree.fromstring", "lxml.etree.parse", "lxml.etree.XML", "etree.fromstring", "etree.parse", "etree.XML",
                      "xml.dom.minidom.parseString", "xml.dom.minidom.parse", "xml.sax.parseString", "xml.sax.parse", "minidom.parseString",
                      "xml.etree.ElementTree.fromstring", "ET.fromstring", "ElementTree.fromstring", "xml.dom.pulldom.parseString"):
            lxml = name.startswith(("lxml.", "etree."))
            off = any(k.arg == "resolve_entities" and isinstance(k.value, ast.Constant) and not k.value.value for k in n.keywords)
            if (lxml and not off) or (not lxml and self.xxe_feature):       # the standard parsers resolve nothing unless asked to
                self.sink("xml", a0, n, f"{name}()")
        elif isinstance(n.func, ast.Attribute) and (short in OT_WRITE and (short not in ("set_value", "set_values", "call_method", "operate", "write_value", "write_string") or OT_WRITE_LOOSE.search(name))):
            self.sink("otw", union(*args[1:] if short in ("write_register", "write_coil", "write_registers", "write_coils", "write_single_register", "write_single_coil") and len(args) > 1 else args, *kw.values()), n, f"{name}()")
        elif isinstance(n.func, ast.Attribute) and short in ("write", "send", "sendall", "send_message", "publish") and OT_WRITE_LOOSE.search(name) and args:
            self.sink("otw", union(*args[:1]), n, f"{name}()")
        elif name in ("make_response", "flask.make_response", "HttpResponse", "HTMLResponse", "render_template_string", "Response", "flask.Response",
                      "Markup", "markupsafe.Markup", "mark_safe", "django.utils.safestring.mark_safe", "jinja2.Template", "Template"):
            if name in ("Response", "flask.Response", "HttpResponse") and any(k.arg in ("mimetype", "content_type") and isinstance(k.value, ast.Constant)
                                                                                and "html" not in str(k.value.value) for k in n.keywords):
                return
            self.sink("code" if "Template" in name or name == "render_template_string" else "html", a0, n, f"{name}()")


def analyse(root: str) -> list[dict]:
    eng = Engine()
    eng.load(root)
    return eng.run()


def scan_path(path: str, repo: str) -> list[dict]:
    """Findings in the shape the rest of the product expects (same fields as the pattern-rule results)."""
    from .normalize import CRITICAL_TAINT_CWE
    out = []
    for f in analyse(path):
        f = dict(f, repo=repo)
        trace = f.pop("dataflow")
        f["dataflow"], f["reachable"], f["exposure"] = True, True, "internet"
        f["dataflow_trace"] = trace
        f["taint_source"] = {"line": trace["source"]["line"], "code": trace["source"]["what"], "via": trace["steps"]}
        f["confidence"] = None
        if f["severity"] == "high" and f["cwe"] in CRITICAL_TAINT_CWE:
            f["severity"] = "critical"
        f.pop("confidence")
        out.append(f)
    return out
