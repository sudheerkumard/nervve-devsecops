# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Cross-function taint analysis for JavaScript, TypeScript, C#, Go, PHP, Ruby, Kotlin, C, C++ and Rust.

One engine works on tree-sitter syntax trees; what differs per language is a small table of node shapes (below) and a
catalogue of sources, sanitisers and sinks held as data in ``data/taint/<language>.json`` so that coverage grows by
adding entries, not code. Taint labels carry the sink kinds already neutralised; each function gets a summary (what its
result and its sinks depend on per parameter), recomputed to a fixed point, so flows are followed across functions and
files. Methods are matched by name and argument count, preferring the same file.

Branches and loops merge instead of overwriting (no path pruning), and unknown calls pass taint through, so results lean
towards reporting; the catalogue's sanitisers and the guards below are what keep findings precise. Needs the optional
``tree-sitter`` packages; a language whose grammar is missing is skipped.
"""
from __future__ import annotations

import importlib
import json
import os
import re
from functools import lru_cache

try:
    from tree_sitter import Language, Parser
except Exception:  # noqa: BLE001 - optional dependency
    Language = Parser = None

from .taint_views import wrap_dart
from .taint_java import sanitiser_kinds

FIX_ROUNDS = 4
ALL = "*"
SKIP = {".git", "node_modules", "target", "build", "dist", "vendor", "bin", "obj", ".venv", "venv", "out", "third_party", "__pycache__"}
DATA = os.path.join(os.path.dirname(__file__), "data", "taint")
SINK_INFO = {
    "cmd": ("CWE-78", "OS command injection", "high"), "code": ("CWE-94", "code injection", "high"),
    "sql": ("CWE-89", "SQL injection", "high"), "path": ("CWE-22", "path traversal", "high"),
    "html": ("CWE-79", "cross-site scripting", "medium"), "xpath": ("CWE-643", "XPath injection", "high"),
    "ldap": ("CWE-90", "LDAP injection", "high"), "deser": ("CWE-502", "unsafe deserialisation", "high"),
    "redirect": ("CWE-601", "open redirect", "medium"), "trust": ("CWE-501", "trust-boundary violation", "medium"),
    "xml": ("CWE-611", "XML external entity (XXE)", "high"), "ssrf": ("CWE-918", "server-side request forgery", "high"),
    "bof": ("CWE-120", "buffer overflow", "high"), "fmt": ("CWE-134", "format string", "high"),
    "alloc": ("CWE-789", "uncontrolled memory allocation", "medium"),
    "otw": ("CWE-20", "untrusted data written to an industrial controller", "high"),
    "tmpl": ("CWE-1336", "template injection", "high"), "nosql": ("CWE-943", "NoSQL injection", "high"),
    "proto": ("CWE-1321", "prototype pollution", "medium"), "header": ("CWE-113", "HTTP header injection", "medium"),
}
FIX = {"cmd": "Do not build commands from input; pass a fixed program and validated arguments.", "code": "Do not evaluate input.",
       "sql": "Use parameterised queries.", "path": "Resolve the path and check it stays inside the intended directory.",
       "html": "Encode the value for the output context before writing it.", "xpath": "Use XPath variables or encode the value.",
       "ldap": "Encode the value for LDAP filters.", "deser": "Do not deserialise untrusted data.", "redirect": "Allow only trusted targets.",
       "trust": "Validate data before storing it in the session.", "xml": "Disable external entities and DTDs.",
       "ssrf": "Allow only known hosts; block internal address ranges.", "bof": "Check the length against the destination size, or use a bounded copy.",
       "fmt": "Pass a constant format string.", "alloc": "Bound the size before allocating.",
       "otw": "Validate range, type and authorisation before writing to a controller.", "tmpl": "Do not build templates from input.",
       "nosql": "Cast input to the expected type; reject operator objects.", "proto": "Reject __proto__, constructor and prototype keys.",
       "header": "Strip line breaks from header values."}

# language -> (module, loader function, file extensions, catalogue file)
LANGS = {
    "javascript": ("tree_sitter_javascript", "language", (".js", ".jsx", ".mjs", ".cjs"), "javascript"),
    "typescript": ("tree_sitter_typescript", "language_typescript", (".ts",), "javascript"),
    "tsx": ("tree_sitter_typescript", "language_tsx", (".tsx",), "javascript"),
    "csharp": ("tree_sitter_c_sharp", "language", (".cs",), "csharp"),
    "go": ("tree_sitter_go", "language", (".go",), "go"),
    "php": ("tree_sitter_php", "language_php", (".php", ".phtml"), "php"),
    "ruby": ("tree_sitter_ruby", "language", (".rb",), "ruby"),
    "kotlin": ("tree_sitter_kotlin", "language", (".kt", ".kts"), "kotlin"),
    "c": ("tree_sitter_c", "language", (".c", ".h"), "c"),
    "cpp": ("tree_sitter_cpp", "language", (".cpp", ".cc", ".cxx", ".hpp", ".hh", ".hxx"), "c"),
    "rust": ("tree_sitter_rust", "language", (".rs",), "rust"),
    "scala": ("tree_sitter_scala", "language", (".scala", ".sc"), "scala"),
    "swift": ("tree_sitter_swift", "language", (".swift",), "swift"),
    "dart": ("tree_sitter_dart", "language", (".dart",), "dart"),
}
IDENT = {"identifier", "identifier_dollar_escaped", "variable_name", "shorthand_property_identifier", "simple_identifier", "constant", "instance_variable", "global_variable", "class_variable"}
FUNC = {"function_declaration", "function_expression", "arrow_function", "method_definition", "function", "generator_function", "generator_function_declaration",
        "method_declaration", "constructor_declaration", "local_function_statement", "lambda_expression", "anonymous_function", "anonymous_function_creation_expression",
        "function_definition", "method", "singleton_method", "lambda", "do_block", "block", "function_item", "closure_expression", "func_literal",
        "arrow_function_expression", "accessor_declaration", "lambda_literal"}
FUNC_REAL = FUNC - {"block", "do_block", "lambda"}                   # a ruby block or lambda is analysed with its enclosing method
COND = {"for_statement", "for_in_statement", "while_statement", "do_statement",
        "for_each_statement", "foreach_statement", "switch_statement", "switch_expression", "case", "when", "try_statement", "catch_clause", "conditional_expression",
        "ternary_expression", "match_expression", "while_expression", "for_expression", "loop_expression", "expression_switch_statement",
        "type_switch_statement", "select_statement", "if_modifier", "unless_modifier", "while_modifier", "until", "while", "for", "when_expression", "try_expression",
        "case_clause", "expression_case", "default_case", "communication_case", "switch_section", "switch_case", "switch_default", "for_range_loop", }
RETURN = {"return_statement", "return", "return_expression", "yield", "return_expr"}
STRING_ONLY = {"string_fragment", "string_content", "string_literal_content", "comment", "number_literal", "integer_literal", "decimal_integer_literal",
               "interpreted_string_literal_content", "raw_string_literal_content", "escape_sequence", "number", "true", "false", "null", "nil"}
ASSIGN_TYPES = {"assignment_expression", "augmented_assignment_expression", "assignment", "operator_assignment", "assignment_statement", "compound_assignment_expr"}
DECL_TYPES = {"val_definition", "var_definition", "initialized_variable_definition", "variable_declarator", "short_var_declaration", "var_spec", "init_declarator", "property_declaration", "let_declaration", "const_spec"}
CALL_TYPES = {"call_expression", "invocation_expression", "function_call_expression", "member_call_expression", "scoped_call_expression", "nullsafe_member_call_expression",
              "call", "new_expression", "object_creation_expression", "method_invocation", "macro_invocation", "instance_expression"}
GUARD = re.compile(r"(?i)(^|[.:>\-])(is_?(numeric|int|integer|digit|digits|alnum|alpha|valid\w*|uuid|email|url|ip|float|number|finite|safe\w*|allowed\w*)|ctype_\w+|filter_var|preg_match|preg_match_all|match|matches|matchstring|fullmatch|test|in_array|array_key_exists|includes|contains|containskey|startswith|starts_with|endswith|ends_with|isdigit|isalnum|isnumeric|isalpha|tryparse|validate\w*|checkvalid\w*|allowlist|whitelist|has_key|member\?|include\?|numeric\?|start_with\?|end_with\?|regexp|rlike)$")
IFS = {"if_statement", "if_expression", "if", "unless", "if_modifier", "unless_modifier", "elsif", "elif_clause", "else_if_clause", "conditional_expression", "ternary_expression"}
EXITS = {"return_statement", "throw_statement", "break_statement", "continue_statement", "return", "break", "next", "raise", "throw_expression", "return_expression",
         "exit_statement", "die_statement", "throw", "continue", "panic", "redo"}
OUTPUT_STMT = {"echo_statement", "print_intrinsic"}
INCLUDE = {"include_expression", "include_once_expression", "require_expression", "require_once_expression"}
SUBSHELL = {"subshell", "shell_command_expression"}
HASHY = {"hash", "pair", "array", "dictionary", "object", "array_creation_expression", "hash_splat_argument", "map"}


def available(lang: str | None = None) -> bool:
    if Parser is None:
        return False
    return bool(_parser(lang)) if lang else any(_parser(l) for l in LANGS)


@lru_cache(maxsize=None)
def _parser(lang: str):
    try:
        mod, fn, _, _ = LANGS[lang]
        return Parser(Language(getattr(importlib.import_module(mod), fn)()))
    except Exception:  # noqa: BLE001 - grammar not installed
        return None


@lru_cache(maxsize=None)
def catalogue(name: str) -> dict:
    try:
        with open(os.path.join(DATA, name + ".json"), encoding="utf-8") as fh:
            raw = json.load(fh)
    except (OSError, ValueError):
        raw = {}
    out = {
        "sources": [re.compile(p) for p in raw.get("sources", [])],
        "source_calls": [re.compile(p) for p in raw.get("source_calls", [])],
        "sources_out": [(re.compile(e["re"]), e.get("args", [])) for e in raw.get("sources_out", [])],
        "sanitisers": [(re.compile(e["re"]), set(e["kinds"])) for e in raw.get("sanitisers", [])],
        "sinks": [(e["kind"], re.compile(e["re"]), e.get("args", "any"), re.compile(e["when"]) if e.get("when") else None, bool(e.get("scalar"))) for e in raw.get("sinks", [])],
        "propagate": [(re.compile(e["re"]), e.get("from", "any"), e.get("to", 0)) for e in raw.get("propagate", [])],
        "param_sources": re.compile(raw["param_sources"]) if raw.get("param_sources") else None,
        "assign_sinks": [(e["kind"], re.compile(e["re"])) for e in raw.get("assign_sinks", [])],
        "callback_sources": [(re.compile(e["re"]), re.compile(e.get("event", ".*")), e.get("params", [0])) for e in raw.get("callback_sources", [])],
        "controller_params": raw.get("controller_params", False),
        "implicit_return": raw.get("implicit_return", False),
        "pass_through": re.compile(raw["pass_through"]) if raw.get("pass_through") else None,
    }
    return out


def merge(a: dict, b: dict) -> dict:
    out = dict(a)
    for k, v in b.items():
        out[k] = (out[k] & v) if k in out else v
    return out


def cleaned(t: dict, kinds) -> dict:
    k = frozenset(kinds)
    return {lab: (c | k) for lab, c in t.items()}


def _txt(n) -> str:
    return n.text.decode("utf-8", "replace") if n is not None else ""


def _norm(s: str) -> str:
    for _ in range(3):
        s = re.sub(r"\([^()]*\)", "()", s)
    return re.sub(r"\s+", "", s)


def _idents(n):
    out = []
    stack = [n]
    while stack:
        x = stack.pop()
        if x.type in IDENT:
            out.append(_txt(x))
            continue
        if x.type in ("string", "string_literal", "encapsed_string", "interpreted_string_literal", "template_string"):
            continue
        stack.extend(x.named_children)
    return out


def _first_ident(n):
    if n is None:
        return None
    if n.type in IDENT:
        return n
    for c in n.named_children:
        if c.type in ("type_identifier", "primitive_type", "predefined_type", "type_annotation", "user_type", "nullable_type", "generic_type"):
            continue
        r = _first_ident(c)
        if r is not None:
            return r
    return None


class _Group:
    def __init__(self, kids):
        self.named_children = kids


class Fn:
    def __init__(self, node, file, lang, cat):
        self.node, self.file, self.lang = node, file, lang
        self.name = _txt(node.child_by_field_name("name")) if node.child_by_field_name("name") is not None else ""
        if node.type == "function_definition" and lang in ("c", "cpp"):
            d = node.child_by_field_name("declarator")
            while d is not None and d.type != "function_declarator" and d.child_by_field_name("declarator") is not None:
                d = d.child_by_field_name("declarator")
            fi = _first_ident(d.child_by_field_name("declarator")) if d is not None and d.child_by_field_name("declarator") is not None else None
            self.name = _txt(fi).split("::")[-1] if fi is not None else ""
            self.pnode = d.child_by_field_name("parameters") if d is not None else None
        else:
            self.pnode = node.child_by_field_name("parameters")
            if self.pnode is None:
                for c in node.named_children:
                    if c.type in ("function_value_parameters", "formal_parameters", "parameter_list", "method_parameters", "lambda_parameters", "parameters"):
                        self.pnode = c
                        break
        if lang == "scala" and node.type == "lambda_expression":
            ps = node.child_by_field_name("parameters")
            if ps is not None:
                self.pnode = _Group([ps] if ps.type == "identifier" else list(ps.named_children))
        if self.pnode is None and lang == "swift":
            ps = [c for c in node.named_children if c.type == "parameter"]
            self.pnode = _Group(ps) if ps else None
        if lang == "scala" and node.type == "lambda_expression" and node.child_by_field_name("body") is None and node.named_children:
            self._lam_body = node.named_children[-1]
        if not self.name and lang == "kotlin":
            self.name = next((_txt(k) for k in node.named_children if k.type == "identifier"), "")
        self.params = self._params()
        self.body = node.child_by_field_name("body") or getattr(self, "_lam_body", None)
        if self.body is None:
            for c in node.named_children:
                if c.type in ("function_body", "block", "compound_statement", "statement_block", "body_statement"):
                    self.body = c
        self.cls = ""
        p = node.parent
        while p is not None:
            if p.type in ("class_declaration", "class_definition", "class", "impl_item"):
                nm = p.child_by_field_name("name")
                self.cls = _txt(nm)
                break
            p = p.parent
        self.ret: dict = {}
        self.sinks: list = []
        self.is_top, self.exports = False, {}
        self.src_params: set = set()
        self.ctrl = bool(cat["controller_params"] and self.cls.endswith("Controller") and node.type == "method_declaration")

    def _params(self) -> list[str]:
        out = []
        self.param_texts = []
        if self.pnode is None:
            if self.node.type in ("arrow_function", "lambda_expression"):
                p = self.node.child_by_field_name("parameter")
                if p is not None:
                    out.append(_txt(p))
            return out
        pend = ""
        for c in self.pnode.named_children:
            if c.type == "parameter_modifiers":
                pend = _txt(c) + " "
                continue
            self.param_texts.append(pend + _txt(c))
            pend = ""
            names = c.children_by_field_name("name") if c.type == "parameter_declaration" else []
            if names:
                out += [_txt(x) for x in names]
                self.param_texts += [self.param_texts[-1]] * (len(names) - 1)
                continue
            tgt = c.child_by_field_name("name") or c.child_by_field_name("pattern") or c.child_by_field_name("declarator") or c
            direct = next((k for k in c.named_children if k.type in IDENT), None) if tgt.id == c.id and self.lang == "kotlin" else None
            ident = direct if direct is not None else _first_ident(tgt)
            out.append(_txt(ident) if ident is not None else "")
        return out


class Engine:
    def __init__(self):
        self.fns: dict[str, list[Fn]] = {}
        self.all: list[Fn] = []
        self.findings: dict[tuple, dict] = {}
        self.langs_seen: set[str] = set()
        self.tops: dict[str, list] = {}

    def load(self, root: str, langs=None, max_files: int = 8000):
        n = 0
        ext = {e: l for l, (_, _, es, _) in LANGS.items() for e in es if not langs or l in langs}
        for d, dirs, files in os.walk(root):
            dirs[:] = [x for x in dirs if x not in SKIP]
            for fn in files:
                lang = ext.get(os.path.splitext(fn)[1].lower())
                if not lang or fn.endswith((".min.js", ".d.ts", ".designer.cs", ".pb.go")):
                    continue
                parser = _parser(lang)
                if parser is None:
                    continue
                n += 1
                if n > max_files:
                    return
                p = os.path.join(d, fn)
                try:
                    if os.path.getsize(p) > 1_500_000:
                        continue
                    with open(p, "rb") as fh:
                        data = fh.read()
                        tree = parser.parse(data)
                    root_node = tree.root_node
                    if lang == "dart":
                        root_node = wrap_dart(root_node, data)
                except (OSError, RecursionError):
                    continue
                self.langs_seen.add(lang)
                self._index(root_node, os.path.relpath(p, root).replace("\\", "/"), lang)

    def _index(self, root, rel, lang):
        cat = catalogue(LANGS[lang][3])
        stack = [root]
        fns = []
        calls = []
        while stack:
            n = stack.pop()
            if n.type in FUNC_REAL:
                fns.append(n)
            elif n.type in CALL_TYPES and cat["callback_sources"]:
                calls.append(n)
            stack.extend(n.named_children)
        made = {}
        if lang in ("javascript", "typescript", "tsx", "php", "ruby"):
            m = Fn.__new__(Fn)                       # top-level statements run as a function of their own
            m.node, m.file, m.lang, m.name, m.pnode, m.params, m.param_texts = root, rel, lang, "", None, [], []
            m.body, m.cls, m.ret, m.sinks, m.src_params, m.ctrl = root, "", {}, [], set(), False
            m.is_top, m.exports = True, {}
            self.all.append(m)
            self.tops.setdefault(lang, []).append(m)
        for n in fns:
            f = Fn(n, rel, lang, cat)
            if f.body is None and n.type != "arrow_function":
                continue
            made[n.id] = f
            self.all.append(f)
            if f.name:
                self.fns.setdefault(f.name, []).append(f)
        for c in calls:
            parts = _call_parts(c, lang)
            if not parts:
                continue
            callee, _, _, args = parts
            for rx, ev, idx in cat["callback_sources"]:
                if not rx.search(_norm(callee)):
                    continue
                if args and ev.search(_txt(args[0]).strip("\"'`")):
                    for a in args:
                        f = made.get(a.id)
                        if f is not None:
                            f.src_params |= set(idx)

    def run(self) -> list[dict]:
        for _ in range(FIX_ROUNDS):
            def snap():
                return [(len(f.ret), len(f.sinks), tuple(sorted(map(str, f.ret))), tuple(sorted(f.exports))) for f in self.all]
            before = snap()
            for f in self.all:
                _An(self, f).run()
            if before == snap():
                break
        return list(self.findings.values())

    def emit(self, lang, kind, labels, file, line, desc, trail):
        for lab, cl in labels.items():
            if lab[0] != "S" or kind in cl or ALL in cl:
                continue
            key = (file, line, kind)
            if key in self.findings:
                continue
            cwe, name, sev = SINK_INFO[kind]
            _, src_desc, sfile, sline = lab
            self.findings[key] = {
                "engine": "sast", "rule_id": f"nervve.taint.{lang}.{kind}", "source_tool": "myelin-taint", "file": file, "line": line, "cwe": cwe,
                "severity": sev, "title": f"Untrusted input reaches {desc} ({name})",
                "dataflow": {"source": {"file": sfile, "line": sline, "what": src_desc}, "steps": trail[:8], "sink": {"file": file, "line": line, "what": desc}},
                "evidence": f"{src_desc} ({sfile}:{sline}) -> {desc} ({file}:{line})" + (f" through {len(trail)} call(s)" if trail else ""),
                "remediation": FIX[kind]}


def _call_parts(n, lang):
    """(callee text, name, receiver node or None, argument nodes) for a call node, else None."""
    t = n.type
    f = n.child_by_field_name("function") or n.child_by_field_name("constructor")
    recv = None
    args_n = n.child_by_field_name("arguments")
    if t in ("function_call_expression", "call_expression", "invocation_expression", "new_expression", "call", "macro_invocation") and lang not in ("kotlin", "ruby", "swift"):
        if t == "macro_invocation":
            f = n.child_by_field_name("macro")
        if f is None:
            return None
        callee = _txt(f)
        for k in ("object", "operand", "expression", "argument", "value"):
            if f.child_by_field_name(k) is not None and f.type != "identifier":
                recv = f.child_by_field_name(k)
                break
    elif t == "instance_expression":
        ty = next((c for c in n.named_children if c.type in ("type_identifier", "stable_type_identifier", "generic_type")), None)
        callee = "new " + _txt(ty)
        args_n = n.child_by_field_name("arguments")
    elif t == "call_expression" and lang == "swift":
        f = n.named_children[0] if n.named_children else None
        if f is None:
            return None
        callee = _txt(f)
        if f.type == "navigation_expression":
            recv = f.child_by_field_name("target")
        cs = next((c for c in n.named_children if c.type == "call_suffix"), None)
        vas = next((c for c in cs.named_children if c.type == "value_arguments"), None) if cs is not None else None
        args = []
        for a in (vas.named_children if vas is not None else []):
            if a.type == "value_argument":
                v = a.child_by_field_name("value") or (a.named_children[-1] if a.named_children else None)
                if v is not None:
                    args.append(v)
            else:
                args.append(a)
        callee = _norm(callee)
        return callee, re.split(r"[.:>\->]+", callee.replace("()", ""))[-1] if callee else "", recv, args
    elif t in ("member_call_expression", "nullsafe_member_call_expression"):
        recv = n.child_by_field_name("object")
        callee = _txt(recv) + "->" + _txt(n.child_by_field_name("name"))
    elif t == "scoped_call_expression":
        callee = _txt(n.child_by_field_name("scope")) + "::" + _txt(n.child_by_field_name("name"))
    elif t == "object_creation_expression":
        ty = n.child_by_field_name("type")
        if ty is None:
            ty = next((c for c in n.named_children if c.type in ("name", "qualified_name", "identifier", "generic_name")), None)
        callee = "new " + _txt(ty)
        if args_n is None:
            args_n = next((c for c in n.named_children if c.type in ("arguments", "argument_list")), None)
    elif t == "call" and lang == "ruby":
        m = n.child_by_field_name("method")
        recv = n.child_by_field_name("receiver")
        callee = (_txt(recv) + "." if recv is not None else "") + _txt(m)
    elif t == "call_expression" and lang == "kotlin":
        f = n.named_children[0] if n.named_children else None
        if f is None:
            return None
        callee = _txt(f)
        if f.type == "navigation_expression" and f.named_children:
            recv = f.named_children[0]
        args_n = next((c for c in n.named_children if c.type == "value_arguments"), None)
    else:
        return None
    args = []
    if args_n is not None:
        for a in args_n.named_children:
            if a.type in ("argument", "value_argument") and a.named_children:
                args.append(a.named_children[-1])
            elif a.type == "comment":
                continue
            else:
                args.append(a)
    callee = ("new " + _norm(callee[4:])) if callee.startswith("new ") else _norm(callee)
    name = re.split(r"[.:>\->]+", callee.replace("()", ""))[-1] if callee else ""
    return callee, name, recv, args


def _targets(n, lang):
    """[(target node, value node, positional)] for an assignment or declaration node, else None."""
    t = n.type
    if t in ("variable_declarator", "var_spec", "const_spec"):
        name = n.child_by_field_name("name")
        val = n.child_by_field_name("value")
        if val is None and lang == "csharp":
            val = next((c for c in reversed(n.named_children) if name is not None and c.id != name.id and c.type != "bracketed_argument_list"), None)
        if name is None or val is None:
            return None
        return _pair(name, val)
    if t in ("short_var_declaration", "assignment_statement"):
        left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
        return _pair(left, right) if left is not None and right is not None else None
    if t in ("val_definition", "var_definition"):
        p, v = n.child_by_field_name("pattern"), n.child_by_field_name("value")
        return [(p, v)] if p is not None and v is not None else None
    if t == "initialized_variable_definition":
        nm, v = n.child_by_field_name("name"), n.child_by_field_name("value")
        return [(nm, v)] if nm is not None and v is not None else None
    if t == "property_declaration" and lang == "swift":
        nm, v = n.child_by_field_name("name"), n.child_by_field_name("value")
        return [(nm, v)] if nm is not None and v is not None else None
    if t in ASSIGN_TYPES:
        left = n.child_by_field_name("left") or n.child_by_field_name("target")
        right = n.child_by_field_name("right") or n.child_by_field_name("result")
        return _pair(left, right) if left is not None and right is not None else None
    if t == "init_declarator":
        d, v = n.child_by_field_name("declarator"), n.child_by_field_name("value")
        return [(d, v)] if d is not None and v is not None else None
    if t == "property_declaration":
        ids = [c for c in n.named_children if c.type == "variable_declaration"]
        vals = [c for c in n.named_children if c.type not in ("variable_declaration", "modifiers", "binding_pattern_kind", "type_constraints")]
        return [(ids[0], vals[-1])] if ids and vals else None
    if t == "let_declaration":
        p, v = n.child_by_field_name("pattern"), n.child_by_field_name("value")
        return [(p, v)] if p is not None and v is not None else None
    return None


def _pair(left, right):
    ls = left.named_children if left.type == "expression_list" else [left]
    rs = right.named_children if right.type == "expression_list" else [right]
    if len(ls) == len(rs):
        return list(zip(ls, rs))
    return [(l, right) for l in ls]


class _An:
    def __init__(self, eng, fn):
        self.e, self.f = eng, fn
        self.lang = fn.lang
        self.cat = catalogue(LANGS[fn.lang][3])
        self.env: dict[str, dict] = {}
        for i, p in enumerate(fn.params):
            if not p:
                continue
            ps = self.cat["param_sources"]
            if i in fn.src_params or fn.ctrl or (ps is not None and i < len(fn.param_texts) and ps.search(fn.param_texts[i])):
                self.env[p] = {("S", f"request data in parameter '{p}'", fn.file, fn.node.start_point[0] + 1): frozenset()}
            else:
                self.env[p] = {("P", i): frozenset()}
            if fn.lang in ("c", "cpp") and p == "argv":
                self.env[p] = {("S", "command-line argument", fn.file, fn.node.start_point[0] + 1): frozenset()}
        self.ret: dict = {}
        self.dead: set = set()

    def run(self):
        f = self.f
        if f.body is None:
            return
        if f.node.type in ("arrow_function", "lambda_expression") and f.body.type not in ("statement_block", "block"):
            self.ret = merge(self.ret, self.ex(f.body))
        else:
            self.visit(f.body, False)
            if self.cat["implicit_return"]:
                last = [c for c in f.body.named_children if c.type != "comment"]
                if last and last[-1].type not in ASSIGN_TYPES and last[-1].type not in RETURN:
                    self.ret = merge(self.ret, self.ex(last[-1]))
        f.ret = self.ret
        if f.is_top:
            f.exports = {k: v for k, v in self.env.items() if any(l[0] == "S" for l in v)}

    # -- statements
    def visit(self, n, cond):
        t = n.type
        if t in FUNC_REAL and n.id != self.f.node.id:
            return                                               # analysed on its own
        if t in OUTPUT_STMT:
            for c in n.named_children:
                self.sink("html", self.ex(c), n, "the response (echo)")
            return
        if t in INCLUDE:
            for c in n.named_children:
                self.sink("path", self.ex(c), n, "an include/require")
                self.import_globals(c)
            return
        if t in SUBSHELL:
            self.sink("cmd", self.ex(n), n, "a shell command")
            return
        if t == "binary_expression" and self.lang in ("cpp", "c") and re.match(r"(std::)?cin\s*>>", _txt(n)):
            src = {("S", "standard input", self.f.file, n.start_point[0] + 1): frozenset()}
            for c in n.named_children[1:]:
                for x in ([c] if c.type in IDENT else [d for d in c.named_children if d.type in IDENT]):
                    self.env[_txt(x)] = src
            return
        if t in ("if_statement", "if_expression", "if", "unless", "elsif", "elif_clause", "else_if_clause") and self.branch(n):
            return
        tg = _targets(n, self.lang) if (t in ASSIGN_TYPES or t in DECL_TYPES) else None
        if tg is not None:
            aug = t in ("augmented_assignment_expression", "operator_assignment") or "+=" in _txt(n)[:60].split("\n")[0] and t in ASSIGN_TYPES
            for target, value in tg:
                self.assign(target, value, cond or aug, n)
            return
        if t in RETURN:
            for c in n.named_children:
                self.ret = merge(self.ret, self.ex(c))
            return
        if t in CALL_TYPES:
            self.ex(n)
            return
        c2 = cond or t in COND
        for c in n.named_children:
            self.visit(c, c2)

    def import_globals(self, arg):
        """PHP include/require shares the global scope: variables that an included script leaves tainted are tainted here.
        The target is resolved from the literal parts of the path; a directory fragment matches every script under it."""
        if self.lang != "php" or not self.f.is_top:
            return
        frags = []
        stack = [arg]
        while stack:
            x = stack.pop()
            if x.type in ("string_content", "string_value", "string_fragment"):
                frags.append(_txt(x))
            else:
                stack.extend(reversed(x.named_children))
        frag = max(frags, key=len, default="").strip().replace("\\", "/")
        if len(frag) < 4 or "/" not in frag and not frag.endswith(".php"):
            return
        frag = frag.lstrip("./")
        for m in self.e.tops.get("php", []):
            if m.file == self.f.file or not m.exports:
                continue
            ok = m.file.endswith(frag) if frag.endswith(".php") else ("/" + frag.rstrip("/") + "/") in ("/" + os.path.dirname(m.file) + "/") or (os.path.dirname(m.file) + "/").endswith(frag.rstrip("/") + "/")
            if ok:
                for var, t in m.exports.items():
                    self.env[var] = merge(self.env[var], t) if var in self.env else t

    def guard_names(self, cond_n):
        """(names validated when the condition is true, whether the guard is negated)"""
        names: set = set()
        neg = False

        def walk(x, negated):
            nonlocal neg
            if x.type in CALL_TYPES:
                parts = _call_parts(x, self.lang)
                if parts and (GUARD.search(parts[0]) or GUARD.search(parts[1])):
                    for a in parts[3] + ([parts[2]] if parts[2] is not None else []):
                        for i in _idents(a):
                            names.add(i)
                    neg = neg or negated
                    return
            if x.type in ("binary_expression", "comparison_operator", "binary", "relational_expression", "equality_expression", "infix_expression"):
                op = _txt(x.child_by_field_name("operator")) if x.child_by_field_name("operator") is not None else ""
                l, r = x.child_by_field_name("left") or x.child_by_field_name("lhs"), x.child_by_field_name("right") or x.child_by_field_name("rhs")
                if op in ("==", "===", "equals", "==="):
                    for a, b in ((l, r), (r, l)):
                        if a is not None and b is not None and a.type in IDENT | {"subscript_expression", "member_expression", "element_access_expression"} and ("string" in b.type or "literal" in b.type or b.type in ("number", "true", "false")):
                            for i in _idents(a):
                                names.add(i)
                            return
                    neg = neg
            nn = negated
            if ("unary" in x.type or x.type in ("not_operator", "not")) and _txt(x).lstrip().startswith(("!", "not ")):
                nn = not negated
            for c in x.named_children:
                walk(c, nn)

        walk(cond_n, False)
        return names, neg

    def branch(self, n) -> bool:
        """if / else: each branch starts from the same state and writes strongly; the results are joined. A branch that
        always leaves (return, throw, exit) does not flow on. A validating condition cleans the checked names on the side
        where the check holds."""
        c = n.child_by_field_name("condition")
        if c is None:
            return False
        self.ex(c)
        cons = n.child_by_field_name("consequence") or n.child_by_field_name("body")
        if cons is None:
            cons = next((k for k in n.named_children if k.id != c.id and k.type not in ("else_clause", "elseif_clause", "else_if_clause", "comment", "else", "elsif", "elif_clause")), None)
        rest = [k for k in n.named_children if k.id != c.id and (cons is None or k.id != cons.id) and k.type != "comment"]
        names, neg = self.guard_names(c)
        base = dict(self.env)

        def start(clean):
            self.env = dict(base)
            if clean:
                for k in names:
                    if k in self.env:
                        self.env[k] = cleaned(self.env[k], [ALL])

        start(bool(names) and not neg)
        if cons is not None:
            self.visit(cons, False)
        e1 = self.env
        start(bool(names) and neg)
        for k in rest:
            self.visit(k, False)
        e2 = self.env
        x1 = cons is not None and self._leaves(cons)
        x2 = bool(rest) and all(self._leaves(k) for k in rest)
        if x1 and not x2:
            self.env = e2
        elif x2 and not x1:
            self.env = e1
        else:
            self.env = self.join(e1, e2)
        return True

    @staticmethod
    def join(a, b):
        out = {}
        for k in set(a) | set(b):
            out[k] = merge(a[k], b[k]) if k in a and k in b else (a.get(k) or b.get(k) or {})
        return out

    def _leaves(self, n) -> bool:
        """The block always ends by leaving the function or loop."""
        if n.type in EXITS:
            return True
        if n.type in ("else_clause", "else", "block", "compound_statement", "statement_block", "body_statement", "then", "declaration_list", "colon_block", "statement_list", "expression_statement"):
            kids = [k for k in n.named_children if k.type != "comment"]
            return bool(kids) and self._leaves(kids[-1])
        if n.type in CALL_TYPES:
            return bool(re.search(r"(^|[.:])(die|exit|abort|panic|fatalError|Exit|Fatal|Fatalf|Fatalln|Panic|halt)$", _norm(_txt(n.child_by_field_name("function") or n))))
        if n.type in ("exit_statement", "die_statement"):
            return True
        return False

    def assign(self, target, value, cond, node):
        v = self.ex(value)
        ttype = target.type
        for kind, rx in self.cat["assign_sinks"]:
            if rx.search(_norm(_txt(target))):
                self.sink(kind, v, node, _norm(_txt(target)))
        if ttype in ("subscript_expression", "element_access_expression", "index_expression", "element_reference", "array_access"):
            base = _first_ident(target)
            if base is not None:
                self.env[_txt(base)] = merge(self.env.get(_txt(base), {}), v)
            return
        if ttype in ("object_pattern", "array_pattern", "tuple_pattern", "tuple_struct_pattern", "destructuring_declaration", "multi_variable_declaration"):
            stack = [target]
            while stack:
                x = stack.pop()
                if x.type in IDENT:
                    self.env[_txt(x)] = v
                stack.extend(x.named_children)
            return
        key = _txt(target) if ttype not in ("pointer_declarator", "array_declarator", "variable_declaration", "tuple_pattern", "object_pattern", "array_pattern", "pointer_expression") else None
        if key is None:
            ident = _first_ident(target)
            key = _txt(ident) if ident is not None else None
        if not key or len(key) > 120:
            return
        if cond and key in self.env:
            self.env[key] = merge(self.env[key], v)
        else:
            self.env[key] = v

    # -- expressions
    def ex(self, n) -> dict:
        if n is None:
            return {}
        t = n.type
        if t in STRING_ONLY or t == "comment":
            return {}
        if t in IDENT:
            key = _txt(n)
            if key in self.env:
                return self.env[key]
            for rx in self.cat["sources"]:
                if rx.search(key):
                    return {("S", key, self.f.file, n.start_point[0] + 1): frozenset()}
            return {}
        if t in FUNC_REAL:
            return {}
        if t == "field_expression" and self.lang == "scala":              # `x.toInt` is a call without parentheses in Scala
            txt = _norm(_txt(n))
            for rx, kinds in self.cat["sanitisers"]:
                if rx.search(txt):
                    inner = self.ex(n.child_by_field_name("value"))
                    return {} if ALL in kinds else cleaned(inner, kinds)
        if t in CALL_TYPES:
            r = self.call(n)
            if r is not None:
                return r
        if n.end_byte - n.start_byte < 200 and t not in ("binary_expression", "string", "template_string", "encapsed_string", "interpolated_string_expression"):
            text = _norm(_txt(n))
            for rx in self.cat["sources"]:
                if rx.search(text):
                    return {("S", text, self.f.file, n.start_point[0] + 1): frozenset()}
            if text in self.env:
                return self.env[text]
        if t in ASSIGN_TYPES and _targets(n, self.lang):
            self.visit(n, False)
            return {}
        out: dict = {}
        for c in n.named_children:
            out = merge(out, self.ex(c))
        return out

    def sink(self, kind, taint, node, desc):
        if not taint:
            return
        line = node.start_point[0] + 1
        conc = {k: c for k, c in taint.items() if k[0] == "S"}
        if conc:
            self.e.emit(self.lang, kind, conc, self.f.file, line, desc, [])
        par = {k: c for k, c in taint.items() if k[0] == "P"}
        if par and not any(r["kind"] == kind and r["line"] == line and r["file"] == self.f.file and set(r["labels"]) == set(par) for r in self.f.sinks):
            self.f.sinks.append({"kind": kind, "labels": par, "file": self.f.file, "line": line, "desc": desc})

    def call(self, n):
        parts = _call_parts(n, self.lang)
        if parts is None:
            return None
        callee, name, recv, arg_nodes = parts
        args = [self.ex(a) for a in arg_nodes]
        rt = self.ex(recv) if recv is not None else {}
        line = n.start_point[0] + 1
        anyt: dict = {}
        for a in args:
            anyt = merge(anyt, a)
        # sources
        for rx, idx in self.cat["sources_out"]:
            if rx.search(callee):
                for i in idx:
                    if i < len(arg_nodes):
                        base = _first_ident(arg_nodes[i])
                        if base is not None:
                            self.env[_txt(base)] = {("S", callee + "()", self.f.file, line): frozenset()}
        for rx in self.cat["source_calls"]:
            if rx.search(callee):
                return {("S", callee + "()", self.f.file, line): frozenset()}
        for rx, frm, to in self.cat["propagate"]:
            if rx.search(callee) and to < len(arg_nodes):
                base = _first_ident(arg_nodes[to])
                if base is not None:
                    src: dict = {}
                    for i, a in enumerate(args):
                        if i != to and (frm == "any" or i in frm):
                            src = merge(src, a)
                    if src:
                        self.env[_txt(base)] = merge(self.env.get(_txt(base), {}), src)
        # sinks
        hit = False
        for kind, rx, which, when, scalar in self.cat["sinks"]:
            if not rx.search(callee):
                continue
            if when is not None and not any(when.search(_txt(a)) for a in arg_nodes):
                continue
            ev = [a if not (scalar and arg_nodes[i].type in HASHY) else {} for i, a in enumerate(args)]
            if which == "any":
                tt = {}
                for a in ev:
                    tt = merge(tt, a)
            elif which == "recv":
                tt = rt
            else:
                tt = {}
                for i in which:
                    if -len(ev) <= i < len(ev):
                        tt = merge(tt, ev[i])
            self.sink(kind, tt, n, callee + "()")
            hit = True
        if hit:
            return {}
        for rx, kinds in self.cat["sanitisers"]:
            if rx.search(callee):
                return cleaned(merge(anyt, rt), kinds) if ALL not in kinds else {}
        kinds = sanitiser_kinds(name)
        if kinds is not None and not self._project(name, len(args)):
            return {} if ALL in kinds else cleaned(merge(anyt, rt), kinds)
        cands = self._project(name, len(args))
        if cands:
            out: dict = {}
            for m in cands:
                out = merge(out, self.apply(m, n, args, rt))
            return out
        if n.end_byte - n.start_byte < 200:
            raw = _txt(n)
            for rx in self.cat["sources"]:
                if rx.search(raw):
                    return {("S", _norm(raw), self.f.file, n.start_point[0] + 1): frozenset()}
        pt = self.cat["pass_through"]
        if pt is not None and not pt.search(callee) and not rt and not recv:
            return {}
        return merge(anyt, rt)

    def _project(self, name, nargs):
        c = [m for m in self.e.fns.get(name, []) if nargs <= len(m.params) and m.lang == self.lang]
        local = [m for m in c if m.file == self.f.file]
        return local or c

    def apply(self, m, call, args, rt):
        def at(i):
            return args[i] if i < len(args) else {}
        out: dict = {}
        for lab, cl in m.ret.items():
            if lab[0] == "S":
                out = merge(out, {lab: cl})
            else:
                out = merge(out, {k: (c | cl) for k, c in at(lab[1]).items()})
        for rec in m.sinks:
            subs: dict = {}
            for lab, cl in rec["labels"].items():
                subs = merge(subs, {k: (c | cl) for k, c in at(lab[1]).items()})
            conc = {k: c for k, c in subs.items() if k[0] == "S"}
            if conc:
                self.e.emit(self.lang, rec["kind"], conc, rec["file"], rec["line"], rec["desc"], [f"{self.f.file}:{call.start_point[0] + 1} calls {m.name}()"])
            par = {k: c for k, c in subs.items() if k[0] == "P"}
            if par and not any(r["kind"] == rec["kind"] and r["line"] == rec["line"] and r["file"] == rec["file"] and set(r["labels"]) == set(par) for r in self.f.sinks):
                self.f.sinks.append({**rec, "labels": par})
        return out


def analyse(root: str, langs=None) -> list[dict]:
    if Parser is None:
        return []
    eng = Engine()
    eng.load(root, langs)
    return eng.run() if eng.all else []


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
