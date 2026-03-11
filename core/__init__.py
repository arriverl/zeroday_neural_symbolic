# 神经-符号对齐核心模块（与技术报告 §3–§4 对应）
from .reasoning_chain import ReasoningChain, Step
from .smt_verifier import SMTVerifier, ConstraintConflict
from .alignment_loop import AlignmentLoop, LoopResult
from .backtrack_controller import BacktrackController, BacktrackStrategy, BacktrackDecision
from .poc_generator import PoCGenerator
from .sandbox import SandboxRunner, SandboxResult, TriggerOutcome
from .static_analysis import StaticAnalysisResult, run_static_analysis
from .vulnerability_report import generate_report

# 三大创新模块（可选依赖）
try:
    from . import nl2smt
except ImportError:
    nl2smt = None
try:
    from . import angr_guided
except ImportError:
    angr_guided = None

__all__ = [
    "ReasoningChain",
    "Step",
    "SMTVerifier",
    "ConstraintConflict",
    "AlignmentLoop",
    "LoopResult",
    "BacktrackController",
    "BacktrackStrategy",
    "BacktrackDecision",
    "PoCGenerator",
    "SandboxRunner",
    "SandboxResult",
    "TriggerOutcome",
    "StaticAnalysisResult",
    "run_static_analysis",
    "generate_report",
]
