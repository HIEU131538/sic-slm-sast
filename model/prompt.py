"""Dung prompt cho cau hinh B / Bnp / D. Giu dong bo voi paper/appendix/prompt.tex.

Moi lan sua noi dung prompt: tang PROMPT_VERSION va ghi vao docs/PROMPT_LOG.md.
"""
from __future__ import annotations

PROMPT_VERSION = "v2"   # v2: them CWE-122, ghi ro cong cu (CodeQL / Flawfinder)
ANSWER_REAL = "REAL"
ANSWER_FALSE = "FALSE"
ALERT_MARK = "/* ALERT */"

SYSTEM = ("You are a security code reviewer. You check alerts produced by static "
          "analyzers (CodeQL or Flawfinder) for C/C++ code.")

TOOL_NAME = {"codeql": "CodeQL (data-flow analysis)", "flawfinder": "Flawfinder (pattern matching, no data-flow analysis)"}

CWE_INFO = {
    "CWE-78": ("OS Command Injection",
               "data that reaches the command-execution call can be controlled by an external source "
               "(network, file, environment, console) and is not restricted to a safe set of values."),
    "CWE-134": ("Use of Externally-Controlled Format String",
                "the format-string argument of a printf-family call can be controlled by an external source."),
    "CWE-121": ("Stack-based Buffer Overflow",
                "a write to a stack-allocated buffer can exceed the size of that buffer."),
    "CWE-122": ("Heap-based Buffer Overflow",
                "a write to a heap-allocated buffer (malloc/new) can exceed the size of that buffer."),
}

QUESTION = ("Can the reported weakness occur at the marked line when the program runs? "
            "Answer REAL if it can. Answer FALSE if the code prevents it "
            "(for example: the data is a constant, is validated, or is bounded).\n"
            "Answer with exactly one word: REAL or FALSE.")


def format_path(steps: list[dict], max_steps: int = 12) -> str:
    if not steps:
        return "Not available for this rule."
    if len(steps) > max_steps:
        half = max_steps // 2
        steps = steps[:half] + [{"file": "...", "line": 0, "code": "..."}] + steps[-half:]
    out = []
    for i, s in enumerate(steps, 1):
        if s["code"] == "...":
            out.append("   ...")
        else:
            out.append(f"{i}. {s['file']}:{s['line']}: {s['code']}")
    return "\n".join(out)


def window_function(code: str, radius: int | None) -> str:
    """Giu `radius` dong quanh dong /* ALERT */ (None = giu nguyen)."""
    if radius is None:
        return code
    lines = code.split("\n")
    idx = next((i for i, l in enumerate(lines) if ALERT_MARK in l), len(lines) // 2)
    lo, hi = max(0, idx - radius), min(len(lines), idx + radius + 1)
    head = ["    /* ... */"] if lo > 0 else []
    tail = ["    /* ... */"] if hi < len(lines) else []
    keep_sig = [lines[0]] if lo > 0 else []          # giu dong khai bao ham
    return "\n".join(keep_sig + head + lines[lo:hi] + tail)


def build_messages(alert: dict, include_path: bool = True, radius: int | None = None) -> list[dict]:
    cwe = alert["cwe_group"]
    name, criterion = CWE_INFO[cwe]
    path_txt = format_path(alert.get("dataflow_path", [])) if include_path else "Not provided."
    user = (
        f"Weakness: {cwe} - {name}\n"
        f"The alert is real only if: {criterion}\n"
        f"Analyzer: {TOOL_NAME.get(alert.get('tool', 'codeql'), alert.get('tool', 'codeql'))}\n"
        f"Analyzer rule: {alert['rule_id']}\n"
        f"Analyzer message: {alert['message']}\n\n"
        f"Data-flow path reported by the analyzer (source -> sink):\n{path_txt}\n\n"
        f"Function containing the alert (the alert line ends with {ALERT_MARK}):\n"
        f"```c\n{window_function(alert['function_code'], radius)}\n```\n\n"
        f"{QUESTION}"
    )
    return [{"role": "system", "content": SYSTEM}, {"role": "user", "content": user}]


def render_prompt(tokenizer, alert: dict, include_path: bool, max_tokens: int):
    """Tra ve (text, so_token, bi_cat) voi text da ap chat template va vua ngan sach token."""
    for radius in (None, 60, 40, 25, 15, 8, 4):
        msgs = build_messages(alert, include_path, radius)
        text = tokenizer.apply_chat_template(msgs, tokenize=False, add_generation_prompt=True)
        n = len(tokenizer(text, add_special_tokens=False)["input_ids"])
        if n <= max_tokens:
            return text, n, radius is not None
    return text, n, True


def answer_token_ids(tokenizer) -> tuple[int, int]:
    """Token dau tien cua REAL va FALSE; bao loi neu trung nhau."""
    r = tokenizer.encode(ANSWER_REAL, add_special_tokens=False)[0]
    f = tokenizer.encode(ANSWER_FALSE, add_special_tokens=False)[0]
    if r == f:
        raise ValueError("Token dau cua REAL va FALSE trung nhau; doi cap tu tra loi.")
    return r, f
