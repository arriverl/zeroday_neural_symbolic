# 沙箱执行与自纠错：运行 PoC/目标程序并根据结果反馈
from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

from config import SANDBOX_TIMEOUT_SEC, SANDBOX_WORK_DIR


def _find_c_compiler() -> str | None:
    """优先 gcc，其次 clang；Windows 上若都无则返回 None。"""
    for name in ("gcc", "clang", "g++.exe", "gcc.exe", "clang.exe"):
        if shutil.which(name):
            return name
    return None


class TriggerOutcome:
    """自我纠错 Agent 策略分类（技术报告 §4.5）。"""
    SUCCESS = "success"               # 成功触发漏洞
    UNEXPECTED_EXCEPTION = "unexpected_exception"  # 有异常但非预期漏洞类型
    NO_EXCEPTION = "no_exception"     # 无异常，需调整输入或路径


@dataclass
class SandboxResult:
    """沙箱执行结果（技术报告 §4.5：供自我纠错 Agent 分析）。"""
    return_code: int | None
    stdout: str
    stderr: str
    timed_out: bool
    crash_or_overflow: bool  # 是否观测到崩溃或溢出行为
    suggestion: str  # 自纠错建议（供 Agent 下一轮使用）
    outcome: str = ""  # TriggerOutcome 分类，便于 Agent 策略选择
    gdb_output: str = ""
    valgrind_output: str = ""


def run_sandbox(
    command: list[str],
    cwd: Path | None = None,
    stdin_bytes: bytes | None = None,
    timeout_sec: int = SANDBOX_TIMEOUT_SEC,
) -> SandboxResult:
    """
    在沙箱环境中执行命令，捕获退出码、stdout、stderr。
    根据 return_code 与 stderr 简单判断是否崩溃/溢出。
    """
    cwd = cwd or Path(tempfile.gettempdir())
    try:
        proc = subprocess.run(
            command,
            cwd=cwd,
            input=stdin_bytes,
            capture_output=True,
            timeout=timeout_sec,
        )
        stdout = (proc.stdout or b"").decode("utf-8", errors="replace")
        stderr = (proc.stderr or b"").decode("utf-8", errors="replace")
        # 简单启发式：非零退出、或 stderr 含 crash/overflow/signal
        crash = proc.returncode != 0 or any(
            x in stderr.lower() for x in ["overflow", "crash", "signal", "segmentation", "fault", "invalid write", "invalid read"]
        )
        suggestion = ""
        outcome = TriggerOutcome.NO_EXCEPTION
        if proc.returncode != 0 and not crash:
            suggestion = f"Process exited with code {proc.returncode}; check constraints or environment."
        elif crash:
            suggestion = "Observed possible crash/overflow; consider confirming exploitability."
            outcome = TriggerOutcome.SUCCESS  # 简单启发式：崩溃视为可能成功触发
        return SandboxResult(
            return_code=proc.returncode,
            stdout=stdout,
            stderr=stderr,
            timed_out=False,
            crash_or_overflow=crash,
            suggestion=suggestion,
            outcome=outcome,
        )
    except subprocess.TimeoutExpired:
        return SandboxResult(
            return_code=None,
            stdout="",
            stderr="",
            timed_out=True,
            crash_or_overflow=False,
            suggestion="Execution timed out; consider reducing payload size or timeout.",
            outcome=TriggerOutcome.NO_EXCEPTION,
        )
    except Exception as e:
        return SandboxResult(
            return_code=None,
            stdout="",
            stderr=str(e),
            timed_out=False,
            crash_or_overflow=False,
            suggestion=f"Sandbox error: {e}",
            outcome=TriggerOutcome.NO_EXCEPTION,
        )


def _classify_for_agent(result: SandboxResult, expected_vuln_type: str) -> str:
    """根据执行结果与预期漏洞类型生成自我纠错 Agent 的反馈（技术报告 §4.5）。"""
    if result.timed_out:
        return "沙箱执行超时。建议：减小 payload 或增大超时时间；或检查目标是否卡在循环中。"
    if result.outcome == TriggerOutcome.SUCCESS:
        return "PoC 可能已成功触发漏洞（观测到崩溃/内存错误）。建议：生成漏洞报告并确认可利用性。"
    if result.crash_or_overflow and result.outcome != TriggerOutcome.SUCCESS:
        return "程序异常（崩溃或内存错误），但可能并非预期的漏洞类型。建议：将异常信息反馈给 LLM，重新评估攻击路径或漏洞类型。"
    return "PoC 正常执行且无异常。建议：调整输入参数或约束，或探索其他攻击路径（如更换 target_function）。"


class SandboxRunner:
    """沙箱运行器：编译并运行 PoC；可选 GDB/Valgrind 监控（技术报告 §4.5）。"""

    def __init__(self, work_dir: Path | None = None):
        self.work_dir = Path(work_dir or SANDBOX_WORK_DIR)
        self.work_dir.mkdir(parents=True, exist_ok=True)

    def run_with_gdb(self, exe_path: Path, stdin_bytes: bytes | None = None, timeout_sec: int = SANDBOX_TIMEOUT_SEC) -> SandboxResult:
        """在 gdb 批处理下运行，捕获崩溃堆栈（技术报告 §4.5）。"""
        gdb = shutil.which("gdb") or shutil.which("gdb.exe")
        if not gdb:
            return run_sandbox([str(exe_path)], cwd=self.work_dir, stdin_bytes=stdin_bytes, timeout_sec=timeout_sec)
        batch = "run\nquit\n"
        try:
            proc = subprocess.run(
                [gdb, "-batch", "-ex", "run", "-ex", "quit", str(exe_path)],
                cwd=self.work_dir,
                input=stdin_bytes,
                capture_output=True,
                timeout=timeout_sec + 5,
            )
            stdout = (proc.stdout or b"").decode("utf-8", errors="replace")
            stderr = (proc.stderr or b"").decode("utf-8", errors="replace")
            crash = "segmentation" in stderr.lower() or "signal" in stdout.lower() or proc.returncode != 0
            r = SandboxResult(
                return_code=proc.returncode,
                stdout=stdout,
                stderr=stderr,
                timed_out=False,
                crash_or_overflow=crash,
                suggestion="GDB run completed; check stdout/stderr for backtrace." if crash else "",
                outcome=TriggerOutcome.SUCCESS if crash else TriggerOutcome.NO_EXCEPTION,
                gdb_output=stdout + "\n" + stderr,
            )
            r.suggestion = _classify_for_agent(r, "")
            return r
        except subprocess.TimeoutExpired:
            return SandboxResult(None, "", "", True, False, "GDB run timed out.", TriggerOutcome.NO_EXCEPTION)
        except Exception as e:
            return SandboxResult(None, "", str(e), False, False, f"GDB error: {e}", TriggerOutcome.NO_EXCEPTION)

    def run_with_valgrind(self, exe_path: Path, stdin_bytes: bytes | None = None, timeout_sec: int = SANDBOX_TIMEOUT_SEC) -> SandboxResult:
        """使用 valgrind 检测内存错误（技术报告 §4.5）。"""
        valgrind = shutil.which("valgrind") or shutil.which("valgrind.exe")
        if not valgrind:
            return run_sandbox([str(exe_path)], cwd=self.work_dir, stdin_bytes=stdin_bytes, timeout_sec=timeout_sec)
        try:
            proc = subprocess.run(
                [valgrind, "--leak-check=no", str(exe_path)],
                cwd=self.work_dir,
                input=stdin_bytes,
                capture_output=True,
                timeout=timeout_sec + 15,
            )
            stdout = (proc.stdout or b"").decode("utf-8", errors="replace")
            stderr = (proc.stderr or b"").decode("utf-8", errors="replace")
            invalid = "invalid write" in stderr.lower() or "invalid read" in stderr.lower()
            outcome = TriggerOutcome.SUCCESS if invalid else TriggerOutcome.NO_EXCEPTION
            r = SandboxResult(
                return_code=proc.returncode,
                stdout=stdout,
                stderr=stderr,
                timed_out=False,
                crash_or_overflow=invalid or proc.returncode != 0,
                suggestion="",
                outcome=outcome,
                valgrind_output=stderr,
            )
            r.suggestion = _classify_for_agent(r, "")
            return r
        except subprocess.TimeoutExpired:
            return SandboxResult(None, "", "", True, False, "Valgrind timed out.", TriggerOutcome.NO_EXCEPTION)
        except Exception as e:
            return SandboxResult(None, "", str(e), False, False, f"Valgrind error: {e}", TriggerOutcome.NO_EXCEPTION)

    def compile_and_run_c(self, c_path: Path, timeout_sec: int = SANDBOX_TIMEOUT_SEC) -> SandboxResult:
        """编译 C 文件并执行（自动检测 gcc/clang；Windows 无编译器时给出明确提示）。"""
        compiler = _find_c_compiler()
        if not compiler:
            tip = "On Windows: install MinGW-w64 or use WSL. Then add gcc to PATH."
            return SandboxResult(
                return_code=None,
                stdout="",
                stderr="",
                timed_out=False,
                crash_or_overflow=False,
                suggestion=f"No C compiler (gcc/clang) found. {tip}",
                outcome=TriggerOutcome.NO_EXCEPTION,
            )
        exe = c_path.with_suffix("") if c_path.suffix == ".c" else c_path.with_name(c_path.stem + "_out")
        if sys.platform == "win32":
            exe = exe.with_suffix(".exe")
        compile_cmd = [compiler, "-o", str(exe), str(c_path)]
        try:
            comp = run_sandbox(compile_cmd, cwd=self.work_dir, timeout_sec=timeout_sec)
        except Exception as e:
            return SandboxResult(
                return_code=None,
                stdout="",
                stderr=str(e),
                timed_out=False,
                crash_or_overflow=False,
                suggestion=f"Compile failed: {e}. On Windows install MinGW-w64 and add gcc to PATH.",
                outcome=TriggerOutcome.NO_EXCEPTION,
            )
        if comp.return_code != 0:
            suggestion = "Compilation failed; fix PoC code or check compiler."
            if "找不到" in (comp.stderr or "") or "not found" in (comp.stderr or "").lower() or not comp.stderr.strip():
                suggestion = "Compiler not in PATH or failed to run. On Windows: install MinGW-w64 and add bin to PATH."
            return SandboxResult(
                return_code=comp.return_code,
                stdout=comp.stdout,
                stderr=comp.stderr,
                timed_out=False,
                crash_or_overflow=False,
                suggestion=suggestion,
                outcome=TriggerOutcome.NO_EXCEPTION,
            )
        run_result = run_sandbox([str(exe)], cwd=self.work_dir, timeout_sec=timeout_sec)
        run_result.suggestion = _classify_for_agent(run_result, "")
        return run_result

    def run_with_payload(self, target_bin: Path, payload_path: Path, timeout_sec: int = SANDBOX_TIMEOUT_SEC) -> SandboxResult:
        """使用 payload 文件作为 stdin 运行目标二进制。"""
        payload = payload_path.read_bytes()
        return run_sandbox([str(target_bin)], cwd=self.work_dir, stdin_bytes=payload, timeout_sec=timeout_sec)
