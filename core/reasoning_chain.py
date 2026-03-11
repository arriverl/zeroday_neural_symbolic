# LLM 推理链：生成潜在攻击路径（Reasoning Chain）
from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from typing import Any

from config import LLM_MODEL, OPENAI_API_KEY, OPENAI_BASE_URL, LLM_PROVIDER, REASONING_CHAIN_MAX_STEPS


@dataclass
class Step:
    """推理链中的单步：描述一个约束或分支条件。"""
    step_id: int
    description: str
    # 可被 SMT 解析的约束表述（如 "len(input) > buffer_size"）
    constraint_natural: str
    # 可选：变量与类型，便于转 SMT
    variables: dict[str, str] = field(default_factory=dict)


@dataclass
class ReasoningChain:
    """由 LLM 生成的攻击路径推理链（技术报告 §4.1 结构化 JSON）。"""
    target_description: str
    steps: list[Step] = field(default_factory=list)
    raw_llm_output: str = ""
    # 技术报告要求的字段
    vulnerability_type: str = ""       # 如 buffer_overflow, format_string, integer_overflow
    target_function: str = ""
    target_line: str | int | None = None
    constraints: list[str] = field(default_factory=list)  # 符号约束列表，与 steps 中 constraint_natural 可重叠
    variables: dict[str, str] = field(default_factory=dict)

    def to_prompt_feedback(self, conflict: str | None = None, strategy_hint: str | None = None) -> str:
        """生成带验证反馈的 prompt 片段。"""
        lines = [
            f"目标: {self.target_description}",
            "当前推理链:",
        ]
        for s in self.steps:
            lines.append(f"  {s.step_id}. {s.description} (约束: {s.constraint_natural})")
        if conflict:
            lines.append("")
            lines.append("【SMT 验证反馈 - 约束冲突】")
            lines.append(conflict)
            if strategy_hint:
                lines.append("")
                lines.append("【回溯策略】")
                lines.append(strategy_hint)
            else:
                lines.append("请根据上述冲突修正推理链中的约束或步骤顺序。")
        return "\n".join(lines)


def _call_llm(system: str, user: str, max_tokens: int = 4096) -> str:
    """调用 LLM API，返回回复文本。未配置 API Key 时使用固定 Mock（所有目标输出相同）。"""
    if not OPENAI_API_KEY and LLM_PROVIDER == "openai":
        import sys
        print("[LLM] 未检测到 OPENAI_API_KEY，使用 Mock 推理链（所有目标将得到相同结果）。配置 API Key 后将调用真实大模型。", file=sys.stderr)
        return _mock_reasoning_chain(user)

    try:
        from openai import OpenAI
        client = OpenAI(api_key=OPENAI_API_KEY or "sk-dummy", base_url=OPENAI_BASE_URL or None)
        resp = client.chat.completions.create(
            model=LLM_MODEL,
            messages=[
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
            max_tokens=max_tokens,
            temperature=0.3,
        )
        return (resp.choices[0].message.content or "").strip()
    except Exception as e:
        return f"[LLM Error: {e}]\n" + _mock_reasoning_chain(user)


def _mock_reasoning_chain(user: str) -> str:
    """无 API Key 时的模拟推理链（用于演示与测试）。"""
    return json.dumps({
        "target": "Buffer overflow in read_input: len(input) > BUFFER_SIZE",
        "vulnerability_type": "buffer_overflow",
        "target_function": "read_input",
        "target_line": 10,
        "constraints": ["len_input >= 0", "buffer_size == 64", "len_input > buffer_size"],
        "steps": [
            {"step_id": 1, "description": "Input length is under user control.", "constraint_natural": "len_input >= 0"},
            {"step_id": 2, "description": "Buffer has fixed size BUFFER_SIZE.", "constraint_natural": "buffer_size == 64"},
            {"step_id": 3, "description": "No bounds check before copy.", "constraint_natural": "len_input > buffer_size"},
        ],
        "variables": {"len_input": "int", "buffer_size": "int"},
    }, ensure_ascii=False, indent=2)


def parse_chain_from_llm(raw: str) -> ReasoningChain:
    """从 LLM 原始输出解析出 ReasoningChain。支持 JSON 或简单列表。"""
    raw = raw.strip()
    # 若包含 [LLM Error]，尝试截取 JSON 部分
    if "[LLM Error:" in raw:
        try:
            start = raw.find("{")
            if start >= 0:
                raw = raw[start:]
        except Exception:
            pass

    def _extract_json(s: str) -> dict | None:
        t = s.strip()
        if "```json" in t:
            t = t.split("```json")[1].split("```")[0].strip()
        elif "```" in t:
            t = t.split("```")[1].split("```")[0].strip()
        try:
            return json.loads(t)
        except json.JSONDecodeError:
            return None

    data = _extract_json(raw)
    if data is None and raw != raw.strip():
        data = _extract_json(raw.strip())
    if data is None and "reasoning_chain" in raw:
        try:
            start = raw.find("{"); end = raw.rfind("}") + 1
            if start >= 0 and end > start:
                data = json.loads(raw[start:end])
                if "reasoning_chain" in data and "steps" not in data:
                    data["steps"] = data.get("reasoning_chain", [])
        except Exception:
            pass
    if data is None:
        return _fallback_chain(raw)

    target = data.get("target", data.get("target_description", "Unknown target"))
    steps = []
    for s in data.get("steps", []):
        if isinstance(s, dict):
            steps.append(Step(
                step_id=int(s.get("step_id", len(steps) + 1)),
                description=str(s.get("description", "")),
                constraint_natural=str(s.get("constraint_natural", "")),
                variables=s.get("variables", {}),
            ))
        else:
            steps.append(Step(step_id=len(steps) + 1, description=str(s), constraint_natural="", variables={}))

    constraints = data.get("constraints", [])
    if not constraints and steps:
        constraints = [getattr(s, "constraint_natural", "") for s in steps if getattr(s, "constraint_natural", "")]

    return ReasoningChain(
        target_description=target,
        steps=steps,
        raw_llm_output=raw,
        vulnerability_type=data.get("vulnerability_type", ""),
        target_function=data.get("target_function", ""),
        target_line=data.get("target_line"),
        constraints=constraints if isinstance(constraints, list) else [],
        variables=data.get("variables", {}),
    )


def _fallback_chain(raw: str) -> ReasoningChain:
    """解析失败时返回单步链。"""
    return ReasoningChain(
        target_description="Parse failed; using raw as single step",
        steps=[Step(1, raw[:200], "true", {})],
        raw_llm_output=raw,
    )


SYSTEM_PROMPT = """你是一个安全分析专家，专门分析 C/C++ 程序中的内存安全漏洞（如缓冲区溢出、整数溢出、Use-After-Free、格式化字符串等）。
你的任务是根据给定的源码、IR 摘要或程序描述，生成一条「攻击路径推理链」：即为了触发漏洞，输入需要满足的一系列逻辑条件（约束）。
请以 JSON 格式输出，必须包含以下字段：
- target: 漏洞目标简述
- vulnerability_type: 漏洞类型，如 buffer_overflow, format_string, integer_overflow, use_after_free
- target_function: 目标函数名
- target_line: 目标行号或关键位置（可选）
- constraints: 符号约束列表，如 ["len_input > buffer_size", "buffer_size == 64"]
- steps: 步骤列表，每步含 step_id, description, constraint_natural（可被 SMT 形式化的约束，如 "len_input > buffer_size"）
- variables: 变量名到类型的映射，如 {"len_input": "int", "buffer_size": "int"}
约束描述应便于转为 SMT，使用变量名与比较运算符（>, <, >=, <=, ==）。

示例（仅作格式参考）：
{"target": "buffer overflow in read_input", "vulnerability_type": "buffer_overflow", "target_function": "read_input", "target_line": 10, "constraints": ["len_input >= 0", "buffer_size == 64", "len_input > buffer_size"], "steps": [{"step_id": 1, "description": "Input length under control.", "constraint_natural": "len_input >= 0"}, {"step_id": 2, "description": "Buffer fixed size.", "constraint_natural": "buffer_size == 64"}, {"step_id": 3, "description": "No bounds check.", "constraint_natural": "len_input > buffer_size"}], "variables": {"len_input": "int", "buffer_size": "int"}}"""


def generate_reasoning_chain(
    source_code_or_description: str,
    feedback_conflict: str | None = None,
    previous_chain: ReasoningChain | None = None,
    cfg_or_ir_summary: str | None = None,
    strategy_hint: str | None = None,
) -> ReasoningChain:
    """
    使用 LLM 生成或修正推理链（技术报告 §4.1：含 CFG/IR、历史回溯、策略引导）。
    - source_code_or_description: 目标源码或文字描述
    - feedback_conflict: SMT/符号执行返回的约束冲突或高级语义反馈
    - previous_chain: 上一轮推理链，用于修正
    - cfg_or_ir_summary: 静态分析得到的 CFG/IR 摘要，丰富 Prompt
    - strategy_hint: 回溯策略提示，如「仅微调约束」或「请重新推理攻击路径」
    """
    if previous_chain and feedback_conflict:
        user = previous_chain.to_prompt_feedback(feedback_conflict, strategy_hint=strategy_hint)
        user += "\n\n请输出修正后的完整 JSON 推理链（含 vulnerability_type, target_function, constraints, steps, variables）。"
    else:
        user = ""
        if cfg_or_ir_summary:
            user += "【程序 IR/CFG 摘要】\n" + cfg_or_ir_summary[:4000] + "\n\n"
        user += "【目标程序源码或描述】\n" + source_code_or_description[:8000]
        user += "\n\n请分析上述程序并给出触发内存安全漏洞的推理链（JSON，含 vulnerability_type, target_function, constraints, steps, variables）。"

    raw = _call_llm(SYSTEM_PROMPT, user, max_tokens=REASONING_CHAIN_MAX_STEPS * 256)
    chain = parse_chain_from_llm(raw)
    # 解析容错：若得到退化链则重试一次，要求仅输出 JSON
    if len(chain.steps) <= 1 and (not chain.steps or (chain.steps[0].constraint_natural in ("true", "") and len(chain.target_description) < 30)):
        user_retry = user + "\n\n请仅输出一行合法 JSON，不要包含 markdown 或解释。"
        chain = parse_chain_from_llm(_call_llm(SYSTEM_PROMPT, user_retry, max_tokens=REASONING_CHAIN_MAX_STEPS * 256))
    return chain
