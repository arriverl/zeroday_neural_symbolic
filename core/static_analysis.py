# 静态分析：LLVM/Clang 源码解析，生成 IR 与 CFG 摘要（技术报告 §4.4）
from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path


@dataclass
class StaticAnalysisResult:
    """静态分析结果，供 LLM 与符号执行使用。"""
    source_code: str
    ir_path: Path | None  # 生成的 LLVM IR 文件路径（若有）
    cfg_summary: str     # 控制流/关键路径文字描述，供 Prompt 使用
    success: bool        # 是否成功生成 IR
    raw_stderr: str = ""
    reason: str = ""     # 失败时的可读原因（便于日志排查）


def run_static_analysis(source_path: Path | None, source_code: str, work_dir: Path) -> StaticAnalysisResult:
    """
    对 C 源码进行静态分析：优先使用 clang -S -emit-llvm 生成 IR；
    若无可用的 clang，则仅返回源码与占位 CFG 摘要。
    """
    cfg_summary = "CFG: 未提供（未使用 clang 生成 IR）"
    ir_path: Path | None = None
    success = False
    raw_stderr = ""
    reason = ""

    clang = shutil.which("clang") or shutil.which("clang.exe")
    if clang and source_path and source_path.exists() and source_path.suffix.lower() in (".c", ".cc", ".cpp"):
        work_dir.mkdir(parents=True, exist_ok=True)
        ir_path = work_dir / "target.ll"
        try:
            proc = subprocess.run(
                [clang, "-S", "-emit-llvm", "-o", str(ir_path), str(source_path)],
                cwd=work_dir,
                capture_output=True,
                timeout=60,
            )
            raw_stderr = (proc.stderr or b"").decode("utf-8", errors="replace")
            if proc.returncode == 0 and ir_path.exists():
                success = True
                # 简短摘要：取 IR 前 50 行或函数列表，供 LLM 上下文使用
                ir_text = ir_path.read_text(encoding="utf-8", errors="replace")
                lines = ir_text.splitlines()[:60]
                cfg_summary = "LLVM IR 摘要（前 60 行）:\n" + "\n".join(lines)
                if len(ir_text.splitlines()) > 60:
                    cfg_summary += "\n..."
            else:
                reason = f"clang 编译未成功 (returncode={proc.returncode})"
                if raw_stderr.strip():
                    reason += f"; stderr 前 200 字: {raw_stderr.strip()[:200]}"
        except Exception as e:
            raw_stderr = str(e)
            reason = f"clang 执行异常: {e}"
            cfg_summary = f"CFG: 生成 IR 失败（{e}），仅使用源码分析。"
    else:
        if not source_path or not source_path.exists():
            reason = "无源文件路径或文件不存在"
            cfg_summary = "CFG: 无源文件路径，仅基于源码片段进行推理。请关注函数调用与缓冲区操作。"
        elif source_path and source_path.suffix.lower() not in (".c", ".cc", ".cpp"):
            reason = f"源文件扩展名不支持（需 .c/.cc/.cpp）: {source_path.suffix}"
            cfg_summary = "CFG: 仅支持 C/C++ 源文件生成 IR。"
        else:
            reason = "未检测到 clang（请安装 LLVM/Clang 并加入 PATH）"
            cfg_summary = "CFG: 未检测到 clang，仅使用源码进行推理。安装 LLVM/Clang 可生成 IR 以丰富上下文。"

    source = source_code
    if source_path and source_path.exists() and not source_code.strip():
        source = source_path.read_text(encoding="utf-8", errors="replace")

    return StaticAnalysisResult(
        source_code=source,
        ir_path=ir_path,
        cfg_summary=cfg_summary,
        success=success,
        raw_stderr=raw_stderr,
        reason=reason,
    )
