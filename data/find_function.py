"""Tim ham bao quanh mot dong code va bo comment, dung tree-sitter.

Cai dat:  pip install tree-sitter tree-sitter-c tree-sitter-cpp
Da chay thu voi tree-sitter 0.25 (Python 3.12).
"""
from functools import lru_cache
from pathlib import Path

import tree_sitter_c
import tree_sitter_cpp
from tree_sitter import Language, Parser

_LANGS = {
    ".c": Language(tree_sitter_c.language()),
    ".cpp": Language(tree_sitter_cpp.language()),
    ".cc": Language(tree_sitter_cpp.language()),
    ".h": Language(tree_sitter_cpp.language()),
}


@lru_cache(maxsize=256)
def _parse_cached(path_str: str):
    path = Path(path_str)
    src = path.read_bytes()
    lang = _LANGS.get(path.suffix.lower(), _LANGS[".cpp"])
    return src, Parser(lang).parse(src)


def _parse(path: Path):
    return _parse_cached(str(path.resolve()))


def _function_name(node, src: bytes) -> str:
    """Lay ten ham tu node function_definition (C va C++)."""
    decl = node.child_by_field_name("declarator")
    while decl is not None and decl.type not in ("identifier", "field_identifier",
                                                 "qualified_identifier", "destructor_name",
                                                 "operator_name"):
        nxt = decl.child_by_field_name("declarator")
        if nxt is None:
            break
        decl = nxt
    return src[decl.start_byte:decl.end_byte].decode(errors="replace") if decl else "<unknown>"


def find_enclosing_function(path: str, line: int):
    """Tra ve (ten_ham, dong_bat_dau, dong_ket_thuc, code_ham) chua `line` (dem tu 1).
    Tra ve None neu dong do khong nam trong ham nao."""
    p = Path(path)
    src, tree = _parse(p)
    row = line - 1
    best = None
    stack = [tree.root_node]
    while stack:
        node = stack.pop()
        if node.start_point[0] <= row <= node.end_point[0]:
            if node.type == "function_definition":
                best = node          # lay ham trong cung (ham long nhau / method)
            stack.extend(node.children)
    if best is None:
        return None
    code = src[best.start_byte:best.end_byte].decode(errors="replace")
    return _function_name(best, src), best.start_point[0] + 1, best.end_point[0] + 1, code


def strip_comments(code: str, suffix: str = ".c") -> str:
    """Xoa moi comment (/* */ va //), giu nguyen so dong de khong lech vi tri canh bao."""
    lang = _LANGS.get(suffix, _LANGS[".cpp"])
    src = code.encode()
    tree = Parser(lang).parse(src)
    out = bytearray(src)
    stack = [tree.root_node]
    while stack:
        n = stack.pop()
        if n.type == "comment":
            for i in range(n.start_byte, n.end_byte):
                if out[i] not in (10, 13):      # giu ky tu xuong dong
                    out[i] = 32                  # thay bang dau cach
        stack.extend(n.children)
    return out.decode(errors="replace")
