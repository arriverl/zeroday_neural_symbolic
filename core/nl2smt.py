# NL2SMT 桥接：自然语言约束 → 可形式化约束（创新点 3）
# 用 LLM 将 constraint_natural 规范化为规则解析器可处理的单行形式，或直接生成 Z3 表达式字符串
from __future__ import annotations

import re
from typing import Any

from config import OPENAI_API_KEY, LLM_PROVIDER, OPENAI_BASE_URL, LLM_MODEL


def _call_llm_simple(prompt: str, max_tokens: int = 256) -> str:
    """单次短文本 LLM 调用。"""
    if not OPENAI_API_KEY and LLM_PROVIDER == "openai":
        return ""
    try:
        from openai import OpenAI
        client = OpenAI(api_key=OPENAI_API_KEY or "sk-dummy", base_url=OPENAI_BASE_URL or None)
        resp = client.chat.completions.create(
            model=LLM_MODEL,
            messages=[{"role": "user", "content": prompt}],
            max_tokens=max_tokens,
            temperature=0.1,
        )
        return (resp.choices[0].message.content or "").strip()
    except Exception:
        return ""


def _already_canonical(s: str) -> bool:
    """已为 var op number/var 形式则跳过 LLM 调用以省成本。"""
    s = s.strip().lower()
    if not s or len(s) > 150:
        return False
    # 单行且含比较运算符，且左侧像变量名（字母数字下划线）
    if "\n" in s:
        return False
    if not re.search(r"[<>=!]", s):
        return False
    parts = re.split(r"\s*(>=|<=|==|!=|>|<)\s*", s, 1)
    if len(parts) != 3:
        return False
    left, right = parts[0].strip().replace(" ", ""), parts[2].strip().replace(" ", "")
    if not re.match(r"^[a-z_][a-z0-9_]*$", left):
        return False
    return right.isdigit() or re.match(r"^[a-z_][a-z0-9_]*$", right)


def canonicalize_constraint(constraint_natural: str, context_vars: list[str] | None = None) -> str:
    """
    将自然语言约束规范化为单行、规则可解析的形式（如 "len_input > buffer_size"）。
    若已为规范形式则跳过 LLM；若配置了 API 则调用 LLM 做规范化，否则返回原文。
    """
    constraint_natural = (constraint_natural or "").strip()
    if not constraint_natural:
        return ""
    if _already_canonical(constraint_natural):
        return constraint_natural
    context_vars = context_vars or ["len_input", "buffer_size", "size", "offset", "capacity", "n", "len"]
    vars_str = ", ".join(context_vars)
    prompt = f"""将下面关于程序变量的约束改写成一行数学约束，只输出一行，不要解释。
要求：只使用变量名和比较运算符 > < >= <= == != ，变量名用下划线或字母，例如 len_input > buffer_size 或 size == 64。
已有变量名（可选用）: {vars_str}

输入约束：
{constraint_natural}

一行输出："""
    out = _call_llm_simple(prompt)
    if not out:
        return constraint_natural
    # 取第一行，去掉常见前缀
    line = out.split("\n")[0].strip().strip(".").strip()
    if len(line) < 2 or len(line) > 200:
        return constraint_natural
    # 至少包含一个运算符
    if not re.search(r"[<>=!]", line):
        return constraint_natural
    return line


def natural_to_z3_expr(constraint_natural: str, var_map: dict[str, Any]) -> Any:
    """
    将自然语言约束转为 Z3 表达式（先尝试 LLM 规范化，再交给规则解析）。
    若 NL2SMT 模块无法生成有效表达式，返回 None，由调用方用规则解析回退。
    """
    canonical = canonicalize_constraint(constraint_natural, list(var_map.keys()))
    if not canonical:
        return None
    # 委托给 smt_verifier 的规则解析（避免循环导入，这里只做规范化）
    from .smt_verifier import _constraint_to_z3
    import z3
    # 使用新的 solver 仅用于构造表达式，不加入约束
    dummy = z3.Solver()
    return _constraint_to_z3(dummy, canonical, var_map)
