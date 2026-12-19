# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Adapters that give grammars with flat syntax trees the shape the taint engine expects.

Dart's grammar stores `a.b(c).d` as a primary followed by sibling selectors, and a function's signature and body as
siblings. `wrap_dart` rebuilds those as nested member / call / function nodes so the generic engine can read them."""
from __future__ import annotations

import itertools

_ids = itertools.count(1 << 40)


class V:
    """Read-only stand-in for a tree-sitter node (only the parts the engine uses)."""
    __slots__ = ("type", "named_children", "_f", "parent", "start_byte", "end_byte", "start_point", "_src", "id")

    def __init__(self, type_, kids, fields, src, start_byte, end_byte, start_point):
        self.type, self.named_children, self._f, self._src = type_, kids, fields, src
        self.start_byte, self.end_byte, self.start_point = start_byte, end_byte, start_point
        self.parent, self.id = None, next(_ids)
        for k in kids:
            k.parent = self

    children = property(lambda s: s.named_children)
    child_count = property(lambda s: len(s.named_children))
    text = property(lambda s: s._src[s.start_byte:s.end_byte])

    def child_by_field_name(self, name):
        v = self._f.get(name)
        return v[0] if v else None

    def children_by_field_name(self, name):
        return list(self._f.get(name, []))


def _span(kids):
    return kids[0].start_byte, kids[-1].end_byte, kids[0].start_point


def _mk(type_, kids, fields, src):
    sb, eb, sp = _span(kids)
    return V(type_, kids, fields, src, sb, eb, sp)


def _chain(head, sels, src):
    """head selector selector ... -> nested member_expression / call_expression / subscript_expression nodes."""
    cur, i = head, 0
    while i < len(sels):
        s = sels[i]
        inner = s.named_children[0] if s.named_children else None
        kind = inner.type if inner is not None else ""
        if kind == "unconditional_assignable_selector" or kind == "conditional_assignable_selector":
            prop = next((c for c in inner.named_children if c.type == "identifier"), None)
            mem = _mk("member_expression", [cur] + ([prop] if prop is not None else []), {"object": [cur], "property": [prop] if prop is not None else []}, src)
            mem.end_byte = (prop.end_byte if prop is not None else s.end_byte)
            nxt = sels[i + 1] if i + 1 < len(sels) else None
            if nxt is not None and nxt.named_children and nxt.named_children[0].type == "argument_part":
                ap = nxt.named_children[0]
                args = next((c for c in ap.named_children if c.type == "arguments"), None)
                call = _mk("call_expression", [mem] + ([args] if args is not None else []), {"function": [mem], "arguments": [args] if args is not None else []}, src)
                call.end_byte = nxt.end_byte
                cur, i = call, i + 2
                continue
            cur, i = mem, i + 1
        elif kind == "argument_part":
            args = next((c for c in inner.named_children if c.type == "arguments"), None)
            call = _mk("call_expression", [cur] + ([args] if args is not None else []), {"function": [cur], "arguments": [args] if args is not None else []}, src)
            call.end_byte = s.end_byte
            cur, i = call, i + 1
        else:                                                     # index selector or anything else: keep the head's taint
            sub = _mk("subscript_expression", [cur] + list(s.named_children), {"object": [cur]}, src)
            sub.end_byte = s.end_byte
            cur, i = sub, i + 1
    return cur


def _fold(kids, src):
    out, i = [], 0
    while i < len(kids):
        k = kids[i]
        if k.type == "selector":
            j = i
            while j < len(kids) and kids[j].type == "selector":
                j += 1
            if out:
                head = out.pop()
                out.append(_chain(head, kids[i:j], src))
            else:
                out.extend(kids[i:j])
            i = j
            continue
        out.append(k)
        i += 1
    return out


def _sig(k):
    return k.named_children and k.type in ("function_signature", "method_signature", "getter_signature", "constructor_signature")


def wrap_dart(root, src: bytes):
    def go(node):
        kids = [go(c) for c in node.children if c.is_named]
        names = [None] * len(kids)
        # field names of the named children
        idx = 0
        fields: dict = {}
        for i, c in enumerate(node.children):
            if not c.is_named:
                continue
            fn = node.field_name_for_child(i)
            if fn:
                fields.setdefault(fn, []).append(kids[idx])
            idx += 1
        del names
        if any(k.type == "selector" for k in kids):
            old = kids
            kids = _fold(kids, src)
            for fn, vs in list(fields.items()):            # keep fields pointing at the folded node
                fields[fn] = [v for v in vs if not v.type == "selector"] or vs
            if node.type in ("initialized_variable_definition", "assignment_expression", "static_final_declaration"):
                for fn in ("value", "right"):
                    if fn in fields:
                        tail = kids[-1]
                        fields[fn] = [tail]
            del old
        # signature + body siblings -> one function node
        merged, i = [], 0
        while i < len(kids):
            k = kids[i]
            if _sig(k) and i + 1 < len(kids) and kids[i + 1].type == "function_body":
                sg = k.named_children[0] if k.type == "method_signature" and k.named_children and k.named_children[0].type == "function_signature" else k
                body = kids[i + 1]
                blk = next((c for c in body.named_children if c.type == "block"), body)
                nm = sg.child_by_field_name("name")
                pl = next((c for c in sg.named_children if c.type == "formal_parameter_list"), None)
                f = _mk("function_declaration", [x for x in (nm, pl, blk) if x is not None], {"name": [nm] if nm is not None else [], "parameters": [pl] if pl is not None else [], "body": [blk]}, src)
                f.start_byte, f.start_point, f.end_byte = k.start_byte, k.start_point, body.end_byte
                merged.append(f)
                i += 2
                continue
            merged.append(k)
            i += 1
        kids = merged
        if node.type == "initialized_variable_definition" and "name" in fields:
            pass
        v = V(node.type, kids, fields, src, node.start_byte, node.end_byte, node.start_point)
        return v
    import sys
    old = sys.getrecursionlimit()
    sys.setrecursionlimit(max(old, 6000))
    try:
        return go(root)
    finally:
        sys.setrecursionlimit(old)
