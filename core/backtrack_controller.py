# 回溯控制器：分析符号执行结果，生成高级语义反馈与推理引导策略（技术报告 §4.3）
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

from .smt_verifier import ConstraintConflict

# 反馈记忆：保留最近若干次 (冲突片段, 建议) 供相似冲突复用
FEEDBACK_MEMORY_MAX = 20
try:
    from config import BACKTRACK_FEEDBACK_MEMORY_MAX
    FEEDBACK_MEMORY_MAX = BACKTRACK_FEEDBACK_MEMORY_MAX
except ImportError:
    pass


class BacktrackStrategy(Enum):
    """推理引导策略：微调 / 重新推理 / 启发式优化。"""
    FINE_TUNE = "fine_tune"           # 轻微约束冲突，在当前路径上局部修正
    RETHINK = "rethink"               # 严重冲突或多次失败，放弃当前路径重新推理
    HEURISTIC = "heuristic"           # 启发式调整探索方向


@dataclass
class BacktrackDecision:
    """回溯控制器的输出：反馈文本 + 策略。"""
    feedback_for_llm: str   # 转化为 LLM 可理解的高级语义反馈
    strategy: BacktrackStrategy
    strategy_hint: str       # 给 LLM 的策略提示句子


class BacktrackController:
    """
    结果分析、反馈生成、推理引导（技术报告 §4.3）。
    维护历史尝试与失败原因，并根据反馈记忆对相似冲突复用建议。
    """

    def __init__(self, max_fine_tune_before_rethink: int = 2):
        self.max_fine_tune_before_rethink = max_fine_tune_before_rethink
        self.attempt_history: list[str] = []
        self.feedback_memory: list[tuple[str, str]] = []  # (冲突片段, 建议)

    def _remember(self, conflict_snippet: str, suggestion: str) -> None:
        if not conflict_snippet or not suggestion:
            return
        self.feedback_memory.append((conflict_snippet[:200], suggestion[:200]))
        if len(self.feedback_memory) > FEEDBACK_MEMORY_MAX:
            self.feedback_memory.pop(0)

    def _recall_similar(self, conflict_description: str) -> str:
        if not conflict_description or not self.feedback_memory:
            return ""
        desc_lower = conflict_description.lower()
        for snippet, suggestion in reversed(self.feedback_memory[-10:]):
            if snippet.lower() in desc_lower or any(w in desc_lower for w in snippet.split()[:3] if len(w) > 2):
                return f"\n[历史类似冲突曾采用] {suggestion}"
        return ""

    def analyze_and_decide(self, conflict: ConstraintConflict, round_index: int) -> BacktrackDecision:
        """
        分析符号执行/ SMT 验证的冲突结果，生成反馈与策略，并更新反馈记忆。
        """
        self.attempt_history.append(conflict.conflict_description[:300])

        # 优先使用验证器给出的高级语义反馈
        feedback = conflict.semantic_feedback or conflict.conflict_description
        if conflict.unsat_core:
            feedback = conflict.semantic_feedback or (
                "以下约束构成不可满足核心（MUS），请修正其一或放宽条件：\n" +
                "\n".join(f"  - {c}" for c in conflict.unsat_core[:10])
            )

        # 策略选择：多次微调仍失败则建议重新推理
        if round_index >= self.max_fine_tune_before_rethink:
            strategy = BacktrackStrategy.RETHINK
            strategy_hint = "当前攻击路径在多次修正后仍不可满足。请放弃当前路径，从新的起点或以不同的漏洞类型（如换 target_function）重新生成攻击路径与约束。"
        elif "unknown" in conflict.conflict_description.lower() or "超时" in conflict.conflict_description:
            strategy = BacktrackStrategy.HEURISTIC
            strategy_hint = "求解超时或未知。建议简化约束（如减少变量或放宽范围），或先修正最可能导致冲突的单一约束后再验证。"
        else:
            strategy = BacktrackStrategy.FINE_TUNE
            strategy_hint = "请仅对当前推理链进行局部修正：根据上述冲突调整约束或变量取值范围，保持 target_function 与漏洞类型不变。"

        # 反馈记忆：从历史相似冲突中召回建议并附加
        similar = self._recall_similar(conflict.conflict_description)
        if similar:
            strategy_hint = strategy_hint.rstrip() + similar
        self._remember(conflict.conflict_description[:200], strategy_hint[:200])

        return BacktrackDecision(
            feedback_for_llm=feedback,
            strategy=strategy,
            strategy_hint=strategy_hint,
        )

    def reset(self) -> None:
        """新一轮目标时清空历史。"""
        self.attempt_history.clear()
