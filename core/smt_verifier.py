# SMT 约束验证：验证推理链的可达性并返回冲突反馈
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from config import SMT_TIMEOUT_MS, Z3_SEED, SMT_MINIMAL_POC, SMT_MINIMIZE_VAR, USE_NL2SMT

if TYPE_CHECKING:
    from .reasoning_chain import ReasoningChain


@dataclass
class ConstraintConflict:
    """SMT 验证发现的约束冲突（技术报告 §4.2：含 MUS 与反馈）。"""
    satisfiable: bool
    conflict_description: str
    model_if_sat: dict[str, Any] | None = None  # 变量取值，用于后续 PoC 生成
    unsat_core: list[str] = field(default_factory=list)  # 最小不可满足核心约束（MUS）
    semantic_feedback: str = ""  # 供回溯控制器转化为 LLM 可理解的高级语义反馈


def _constraint_to_z3(solver, constraint_natural: str, var_map: dict):
    """
    将自然语言约束近似转化为 Z3 表达式。
    变量名保留原始大小写，以区分 BUFFER_SIZE（源缓冲）与 buffer_size（目标缓冲）等。
    """
    import z3
    raw = constraint_natural.strip()
    c = raw.lower()
    # 预填常见名（小写），LLM 可能用大写如 BUFFER_SIZE
    for name in ["len_input", "buffer_size", "size", "offset", "capacity", "n", "len", "input_length", "target_size"]:
        if name not in var_map:
            var_map[name] = z3.Int(name)
    # 在原始字符串上按操作符分割，保留变量名大小写（避免 BUFFER_SIZE 与 buffer_size 被合并）
    for op, z3_op in [
        (">=", lambda a, b: a >= b),
        ("<=", lambda a, b: a <= b),
        ("==", lambda a, b: a == b),
        ("!=", lambda a, b: a != b),
        (">", lambda a, b: a > b),
        ("<", lambda a, b: a < b),
    ]:
        if op in c:
            parts = re.split(r"\s*" + re.escape(op) + r"\s*", raw, 1, flags=re.IGNORECASE)
            if len(parts) == 2:
                left = parts[0].strip().replace(" ", "")
                right = parts[1].strip().replace(" ", "")
                try:
                    lv = var_map.get(left, z3.Int(left))
                    if right.isdigit():
                        rv = int(right)
                    else:
                        rv = var_map.get(right, z3.Int(right))
                    return z3_op(lv, rv)
                except Exception:
                    pass
    return None


def _to_semantic_feedback(unsat_core: list[str], conflict_description: str) -> str:
    """将 SMT 冲突转化为 LLM 可理解的高级语义反馈（技术报告 §4.3）。"""
    lines = ["符号执行验证未通过，请根据以下信息修正约束或攻击路径："]
    if unsat_core:
        lines.append("导致冲突的核心约束（MUS）：")
        for c in unsat_core[:10]:
            lines.append(f"  - {c}")
        lines.append("建议：检查上述约束是否同时成立；若某变量取值存在矛盾，请放宽或修正该约束。")
    else:
        lines.append(conflict_description)
    return "\n".join(lines)


def verify_chain_with_smt(
    steps: list,
    variables: dict | None = None,
    extra_constraints: list[str] | None = None,
) -> ConstraintConflict:
    """
    将推理链中的约束转化为 SMT 约束，用 Z3 检查可满足性。
    若不可满足则尝试提取 unsat_core（MUS）并生成高级语义反馈。
    """
    import z3
    var_map = dict(variables or {})
    for k in list(var_map.keys()):
        if isinstance(var_map[k], str) and var_map[k] == "int":
            var_map[k] = z3.Int(k)
    if not var_map:
        var_map = {}

    solver = z3.Solver()
    solver.set("timeout", SMT_TIMEOUT_MS)
    if Z3_SEED is not None:
        solver.set("random_seed", Z3_SEED)

    constraints_added: list[tuple[Any, str]] = []
    track_to_natural: dict[str, str] = {}  # Bool name -> constraint_natural，用于 unsat_core 映射
    for step in steps:
        cn = getattr(step, "constraint_natural", step) if not isinstance(step, str) else step
        if isinstance(cn, str) and cn.strip():
            # 创新点 3：NL2SMT 桥接 — 可选地用 LLM 规范化约束后再解析
            if USE_NL2SMT:
                try:
                    from .nl2smt import canonicalize_constraint
                    cn = canonicalize_constraint(cn, list(var_map.keys())) or cn
                except Exception:
                    pass
            expr = _constraint_to_z3(solver, cn, var_map)
            if expr is not None:
                # 为 MUS 提取：assert_and_track 需要 Z3 Bool，用唯一名创建
                tag = f"c_{len(constraints_added)}"
                track_bool = z3.Bool(tag)
                track_to_natural[tag] = cn
                solver.assert_and_track(expr, track_bool)
                constraints_added.append((step, cn))

    # 创新点 1：LLM 引导的符号执行 — 将路径探索得到的约束并入
    for ec in extra_constraints or []:
        if isinstance(ec, str) and ec.strip():
            expr = _constraint_to_z3(solver, ec.strip(), var_map)
            if expr is not None:
                solver.add(expr)

    result = solver.check()
    if result == z3.sat:
        model = solver.model()
        model_dict = {}
        for d in model.decls():
            if str(d.name()).startswith("c_"):
                continue
            try:
                model_dict[d.name()] = model[d].as_long()
            except Exception:
                model_dict[d.name()] = str(model[d])
        # 创新点 2：最小 PoC 合成 — 在可满足前提下最小化目标变量（含路径约束）
        if SMT_MINIMAL_POC and var_map:
            # 优先最小化「出现在约束中的」长度类变量（保留大小写以匹配 var_map）
            constraint_text = " ".join(
                getattr(s, "constraint_natural", "") if not isinstance(s, str) else str(s)
                for s in steps
            )
            constraint_text_lower = constraint_text.lower()
            length_like = ["input_length", "len_input", "len", "copy_length", "payload_len", SMT_MINIMIZE_VAR.strip()]
            opt_var_name = None
            for name in length_like:
                if name in var_map and name.lower() in constraint_text_lower:
                    opt_var_name = name
                    break
            if opt_var_name is None:
                opt_var_name = SMT_MINIMIZE_VAR.strip()
            for name in ["len_input", "len", "buffer_size", "size", "n", "input_length", "target_size", "BUFFER_SIZE"]:
                if name not in var_map:
                    var_map[name] = z3.Int(name)
            if opt_var_name in var_map:
                try:
                    opt = z3.Optimize()
                    opt.set("timeout", SMT_TIMEOUT_MS)
                    for step in steps:
                        cn = getattr(step, "constraint_natural", "") if not isinstance(step, str) else step
                        if isinstance(cn, str) and cn.strip():
                            expr = _constraint_to_z3(opt, cn, var_map)
                            if expr is not None:
                                opt.add(expr)
                    for ec in extra_constraints or []:
                        if isinstance(ec, str) and ec.strip():
                            e = _constraint_to_z3(opt, ec.strip(), var_map)
                            if e is not None:
                                opt.add(e)
                    obj = var_map[opt_var_name]
                    opt.minimize(obj)
                    if opt.check() == z3.sat:
                        model = opt.model()
                        model_dict = {}
                        for d in model.decls():
                            if str(d.name()).startswith("c_"):
                                continue
                            try:
                                model_dict[d.name()] = model[d].as_long()
                            except Exception:
                                model_dict[d.name()] = str(model[d])
                except Exception:
                    pass
        return ConstraintConflict(
            satisfiable=True,
            conflict_description="",
            model_if_sat=model_dict,
        )
    # unsat 或 unknown
    reason = "约束集不可满足（unsat）"
    if result == z3.unknown:
        reason = "求解超时或未知（unknown）"
    conflict_lines = [f"SMT 结果: {reason}"]
    for _step, cn in constraints_added[-5:]:
        conflict_lines.append(f"  - {cn}")

    unsat_core: list[str] = []
    try:
        if result == z3.unsat:
            core = solver.unsat_core()
            for c in core:
                name = str(c)
                unsat_core.append(track_to_natural.get(name, name))
    except Exception:
        pass
    if not unsat_core and constraints_added:
        unsat_core = [cn for _s, cn in constraints_added[-5:]]

    desc = "\n".join(conflict_lines)
    return ConstraintConflict(
        satisfiable=False,
        conflict_description=desc,
        model_if_sat=None,
        unsat_core=unsat_core,
        semantic_feedback=_to_semantic_feedback(unsat_core, desc),
    )


class SMTVerifier:
    """对外接口：对 ReasoningChain 做 SMT 验证（支持最小 PoC、NL2SMT、angr 路径约束融合）。"""

    def verify(
        self,
        chain: ReasoningChain,
        binary_path: Path | str | None = None,
        extra_constraints: list[str] | None = None,
    ) -> ConstraintConflict:
        from pathlib import Path
        from .reasoning_chain import Step
        variables = {}
        for s in chain.steps:
            variables.update(getattr(s, "variables", {}))
        # 创新点 1：若提供二进制路径且 angr 可用，做 LLM 引导的路径探索并合并约束
        path_constraints: list[str] = list(extra_constraints or [])
        if binary_path and chain.target_function:
            try:
                from .angr_guided import is_available, get_path_constraints_for_chain
                if is_available():
                    path_constraints.extend(
                        get_path_constraints_for_chain(
                            Path(binary_path),
                            chain.target_function,
                            chain.target_line,
                        )
                    )
            except Exception:
                pass
        return verify_chain_with_smt(chain.steps, variables, extra_constraints=path_constraints or None)
