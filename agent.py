# 主 Agent：按技术报告 §3 的完整流水线（静态分析 → 推理-验证-回溯 → PoC → 沙箱 → 报告）
"""
基于「神经-符号」混合推理的 0-Day 漏洞自动化发现系统：
1. 静态分析（LLVM/Clang IR/CFG）
2. LLM 推理引擎 + 符号执行验证器 + 回溯控制器（推理-验证-回溯循环）
3. PoC 生成器（按漏洞类型模板 + 可选 Python 驱动脚本）
4. 沙箱执行与自我纠错 Agent（可选 GDB/Valgrind）
5. 漏洞报告
"""
from __future__ import annotations

import argparse
from pathlib import Path

from config import MAX_ALIGNMENT_ROUNDS, SANDBOX_WORK_DIR

from core import (
    AlignmentLoop,
    PoCGenerator,
    SandboxRunner,
    run_static_analysis,
    generate_report,
)


def main():
    parser = argparse.ArgumentParser(
        description="基于神经-符号混合推理的 0-Day 漏洞自动化发现 Agent（技术报告 §3）"
    )
    parser.add_argument("--target", type=str, default="", help="C 源码路径或程序描述")
    parser.add_argument("--max-rounds", type=int, default=MAX_ALIGNMENT_ROUNDS, help="最大对齐轮次")
    parser.add_argument("--no-static", action="store_true", help="跳过静态分析（不使用 clang IR/CFG）")
    parser.add_argument("--no-poc", action="store_true", help="跳过 PoC 生成与沙箱")
    parser.add_argument("--no-sandbox", action="store_true", help="生成 PoC 但不运行沙箱")
    parser.add_argument("--report", type=str, default="", help="漏洞报告输出路径（Markdown）")
    parser.add_argument("--use-gdb", action="store_true", help="沙箱内使用 gdb 运行以捕获崩溃")
    parser.add_argument("--use-valgrind", action="store_true", help="沙箱内使用 valgrind 检测内存错误")
    parser.add_argument("--binary", type=str, default="", help="已编译目标二进制路径（可选，用于 LLM 引导的 angr 符号执行）")
    args = parser.parse_args()

    work_dir = Path(SANDBOX_WORK_DIR)
    work_dir.mkdir(parents=True, exist_ok=True)

    # 读取目标
    source_path: Path | None = None
    source = ""
    if args.target:
        p = Path(args.target)
        if p.exists():
            source_path = p
            source = p.read_text(encoding="utf-8", errors="replace")
        else:
            source = args.target
    else:
        source = """
        void read_input(char *buf, int size) {
            char input[64];
            gets(input);
            strcpy(buf, input);
        }
        目标：通过控制输入长度触发 buf 溢出。
        """

    # 1. 静态分析（技术报告 §3 步骤 1）
    cfg_summary: str | None = None
    if not args.no_static and source_path and source_path.exists():
        static_result = run_static_analysis(source_path, source, work_dir)
        cfg_summary = static_result.cfg_summary
        print(f"[StaticAnalysis] success={static_result.success}, IR={static_result.ir_path}")
        if not static_result.success and getattr(static_result, "reason", ""):
            print(f"[StaticAnalysis] reason: {static_result.reason}")
    elif not args.no_static and source.strip():
        static_result = run_static_analysis(None, source, work_dir)
        cfg_summary = static_result.cfg_summary
        print(f"[StaticAnalysis] CFG summary length={len(cfg_summary)}")
    else:
        print("[StaticAnalysis] skipped")

    # 2. 推理-验证-回溯循环（含三大创新：angr 引导 / 最小 PoC / NL2SMT）
    binary_path: str | None = args.binary.strip() or None
    if binary_path and not Path(binary_path).exists():
        binary_path = None
    loop = AlignmentLoop(max_rounds=args.max_rounds)
    result = loop.run(source, cfg_or_ir_summary=cfg_summary, binary_path=binary_path)
    print(f"[Alignment] success={result.success}, rounds={result.rounds_used}")
    for h in result.history:
        print(f"  {h}")
    if result.final_chain:
        c = result.final_chain
        print(f"  vulnerability_type={c.vulnerability_type}, target_function={c.target_function}")
        for s in c.steps:
            print(f"    Step {s.step_id}: {s.constraint_natural}")

    if not result.success:
        print("Alignment failed; exit without PoC.")
        if args.report:
            Path(args.report).write_text(
                "# 漏洞发现报告\n\n对齐未成功，未生成 PoC。\n",
                encoding="utf-8",
            )
        return 1

    if args.no_poc:
        print("PoC generation skipped.")
        return 0

    # 3. PoC 生成（技术报告 §3 步骤 5）
    gen = PoCGenerator(work_dir=work_dir)
    code, payload = gen.generate(result.final_chain, result.model_if_sat)
    print("\n[PoC] Generated (vulnerability_type=%s)." % (result.final_chain.vulnerability_type or "buffer_overflow"))
    print("--- PoC snippet ---")
    print(code[:800])
    if len(code) > 800:
        print("...")
    print("---")
    if source_path and source_path.exists():
        gen.generate_driver_script(result.final_chain, result.model_if_sat, target_source_path=source_path)

    if args.no_sandbox:
        print("Sandbox run skipped.")
        if args.report:
            report_text = generate_report(
                result.final_chain,
                result.model_if_sat,
                sandbox_result=None,
                poc_c_path=work_dir / "poc_main.c",
                payload_path=work_dir / "payload.bin",
            )
            Path(args.report).write_text(report_text, encoding="utf-8")
            print(f"Report written to {args.report}")
        return 0

    # 4. 沙箱执行与自我纠错（技术报告 §3 步骤 6）
    sandbox = SandboxRunner(work_dir=work_dir)
    c_path = work_dir / "poc_main.c"
    run_result = None
    if c_path.exists():
        if args.use_valgrind:
            exe = work_dir / "poc_main"
            if not exe.exists():
                sandbox.compile_and_run_c(c_path)  # ensure compiled
            if exe.exists():
                run_result = sandbox.run_with_valgrind(exe, stdin_bytes=payload)
        elif args.use_gdb:
            comp = sandbox.compile_and_run_c(c_path)
            if comp.return_code == 0:
                exe = c_path.with_suffix("") if c_path.suffix == ".c" else work_dir / "poc_main"
                if not exe.suffix and hasattr(Path, "with_suffix"):
                    try:
                        exe = next(work_dir.glob("poc_main*"))
                    except StopIteration:
                        exe = work_dir / "poc_main"
                run_result = sandbox.run_with_gdb(exe, stdin_bytes=payload)
            else:
                run_result = comp
        else:
            run_result = sandbox.compile_and_run_c(c_path)
        print("\n[Sandbox] return_code=%s timed_out=%s outcome=%s" % (
            run_result.return_code, run_result.timed_out, getattr(run_result, "outcome", "N/A")))
        print("Suggestion:", run_result.suggestion)
        if run_result.stderr:
            print("stderr:", run_result.stderr[:500])
    else:
        print("PoC file not found; sandbox skip.")

    # 5. 漏洞报告（技术报告 §3 步骤 7）
    if args.report:
        report_text = generate_report(
            result.final_chain,
            result.model_if_sat,
            sandbox_result=run_result,
            poc_c_path=work_dir / "poc_main.c",
            payload_path=work_dir / "payload.bin",
        )
        Path(args.report).write_text(report_text, encoding="utf-8")
        print(f"\nReport written to {args.report}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
