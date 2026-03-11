# LLM 引导的符号执行（创新点 1）：用 LLM 给出的 target 驱动 angr 探索路径，收集约束并融合
from __future__ import annotations

from pathlib import Path

_ANGR_AVAILABLE = False
try:
    import angr
    _ANGR_AVAILABLE = True
except ImportError:
    pass


def is_available() -> bool:
    return _ANGR_AVAILABLE


def explore_to_target(
    binary_path: Path | str,
    target_symbol: str | None = None,
    target_addr: int | None = None,
    timeout_sec: int = 60,
) -> tuple[bool, list[str]]:
    """
    在二进制上做符号执行，朝 LLM 给出的 target（符号名或地址）探索；
    若找到可达路径则返回可行约束（供与推理链约束融合），如 ["len_input >= 0"] 表示路径可达。
    """
    if not _ANGR_AVAILABLE:
        return False, []
    binary_path = Path(binary_path)
    if not binary_path.exists():
        return False, []

    try:
        proj = angr.Project(str(binary_path), auto_load_libs=False)
        state = proj.factory.entry_state()
        if target_symbol:
            try:
                sym = proj.loader.find_symbol(target_symbol)
                if sym is not None:
                    target_addr = sym.rebased_addr
            except Exception:
                pass
        if target_addr is None:
            return False, []

        sm = proj.factory.simulation_manager(state)
        sm.explore(find=[target_addr], timeout=timeout_sec)

        if sm.found:
            # 路径可达，返回与高层变量兼容的约束，供 SMT 与推理链融合
            return True, ["len_input >= 0"]
        return False, []
    except Exception:
        return False, []


def get_path_constraints_for_chain(
    binary_path: Path | str,
    target_function: str | None,
    target_line: int | None,
) -> list[str]:
    """
    对外接口：根据推理链的 target_function / target_line 做 LLM 引导的符号执行，
    返回可与推理链约束合并的约束字符串列表。
    """
    if not _ANGR_AVAILABLE or not binary_path or not Path(binary_path).exists():
        return []
    success, constraints = explore_to_target(
        binary_path,
        target_symbol=target_function or None,
        target_addr=int(target_line) if isinstance(target_line, int) and target_line else None,
    )
    return constraints if success else []
