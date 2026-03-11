# 推理-验证-回溯主循环：神经-符号对齐（技术报告 §3 架构）
from __future__ import annotations

from dataclasses import dataclass, field

from config import MAX_ALIGNMENT_ROUNDS

from .backtrack_controller import BacktrackController
from .reasoning_chain import ReasoningChain, generate_reasoning_chain
from .smt_verifier import SMTVerifier


@dataclass
class LoopResult:
    """对齐循环结果。"""
    success: bool
    final_chain: ReasoningChain | None
    model_if_sat: dict | None  # 用于 PoC 生成的变量赋值
    rounds_used: int
    history: list[str] = field(default_factory=list)


def run_alignment_loop(
    source_code_or_description: str,
    max_rounds: int = MAX_ALIGNMENT_ROUNDS,
    cfg_or_ir_summary: str | None = None,
    binary_path: str | None = None,
) -> LoopResult:
    """
    执行「推理-验证-回溯」循环（技术报告 §3）：
    1. LLM 基于源码与 CFG/IR 摘要生成推理链
    2. 符号执行验证器（SMT）验证路径可达性
    3. 若不可满足，回溯控制器生成高级语义反馈与策略，引导 LLM 微调或重新推理
    """
    verifier = SMTVerifier()
    backtrack = BacktrackController(max_fine_tune_before_rethink=2)
    history: list[str] = []
    chain: ReasoningChain | None = None
    conflict_feedback: str | None = None
    strategy_hint: str | None = None

    for r in range(max_rounds):
        chain = generate_reasoning_chain(
            source_code_or_description,
            feedback_conflict=conflict_feedback,
            previous_chain=chain,
            cfg_or_ir_summary=cfg_or_ir_summary,
            strategy_hint=strategy_hint,
        )
        history.append(f"Round {r+1}: steps={len(chain.steps)}, vuln_type={chain.vulnerability_type or 'N/A'}")

        result = verifier.verify(chain, binary_path=binary_path)
        if result.satisfiable:
            return LoopResult(
                success=True,
                final_chain=chain,
                model_if_sat=result.model_if_sat,
                rounds_used=r + 1,
                history=history,
            )
        decision = backtrack.analyze_and_decide(result, r)
        conflict_feedback = decision.feedback_for_llm
        strategy_hint = decision.strategy_hint
        history.append(f"Conflict: {decision.strategy.value} - {conflict_feedback[:150]}...")

    return LoopResult(
        success=False,
        final_chain=chain,
        model_if_sat=None,
        rounds_used=max_rounds,
        history=history,
    )


class AlignmentLoop:
    """对外封装：可配置的推理-验证-回溯循环。"""

    def __init__(self, max_rounds: int = MAX_ALIGNMENT_ROUNDS):
        self.max_rounds = max_rounds

    def run(
        self,
        source_code_or_description: str,
        cfg_or_ir_summary: str | None = None,
        binary_path: str | None = None,
    ) -> LoopResult:
        return run_alignment_loop(
            source_code_or_description,
            max_rounds=self.max_rounds,
            cfg_or_ir_summary=cfg_or_ir_summary,
            binary_path=binary_path,
        )
