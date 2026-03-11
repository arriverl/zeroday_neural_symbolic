# PoC 生成：根据验证通过后的模型与漏洞类型生成可执行 PoC（技术报告 §4.4 模板与驱动脚本）
from __future__ import annotations

import shutil
from pathlib import Path

from .reasoning_chain import ReasoningChain

# 漏洞类型与模板选择（技术报告 §4.4）
VULN_BUFFER_OVERFLOW = "buffer_overflow"
VULN_FORMAT_STRING = "format_string"
VULN_INTEGER_OVERFLOW = "integer_overflow"

# 与 LLM/SMT 变量名解耦：多种可能的名字（DeepSeek 等可能用 input_length、BUFFER_SIZE 等）
PAYLOAD_LEN_KEYS = ("len_input", "input_length", "len", "copy_length", "payload_len", "size")
BUFFER_SIZE_KEYS = ("buffer_size", "BUFFER_SIZE", "target_size", "size", "buf_size", "capacity")


def _model_int(model: dict | None, keys: tuple[str, ...], default: int) -> int:
    """从 model 中取第一个存在的非负整数，支持多种变量名。"""
    if not model:
        return default
    for k in keys:
        v = model.get(k)
        if isinstance(v, int) and v >= 0:
            return v
        if isinstance(v, float) and v >= 0:
            return int(v)
    return default


def _payload_len_from_model(model: dict | None, buf_size: int) -> int:
    """从 SMT model 中解析 payload 长度：兼容 len_input/input_length 等，且保证 > buf_size 以触发溢出。"""
    if not model:
        return buf_size + 8
    candidates = []
    for k in PAYLOAD_LEN_KEYS:
        v = model.get(k)
        if isinstance(v, (int, float)) and v >= 0:
            candidates.append(int(v))
    if not candidates:
        return buf_size + 8
    # 取最大者，且至少 buf_size+1 才能触发溢出
    chosen = max(candidates)
    if chosen <= buf_size:
        chosen = buf_size + 8
    return chosen


def _template_buffer_overflow(chain: ReasoningChain, model: dict | None) -> list[str]:
    """缓冲区溢出 PoC 模板；若存在 target_function 则添加触发说明。"""
    lines = [
        "/* Auto-generated PoC: buffer_overflow */",
        f"/* Target: {chain.target_description} */",
    ]
    if getattr(chain, "target_function", None):
        lines.append(f"/* Vulnerable function: {chain.target_function} — run target binary with: ./target < payload.bin or use run_poc.py */")
    lines.extend([
        "#include <stdio.h>",
        "#include <string.h>",
        "#include <stdlib.h>",
        "int main(void) {",
    ])
    if model:
        buf_size = _model_int(model, BUFFER_SIZE_KEYS, 64)
        len_input = _payload_len_from_model(model, buf_size)
        lines.append(f"    size_t payload_len = {len_input};")
        lines.append("    char *payload = (char*)malloc(payload_len + 1);")
        lines.append("    if (!payload) return 1;")
        lines.append("    memset(payload, 'A', payload_len);")
        lines.append("    payload[payload_len] = '\\0';")
        lines.append("    printf(\"Payload length: %zu\\n\", payload_len);")
        lines.append("    fwrite(payload, 1, payload_len, stdout);  /* pipe to target: ./target < payload.bin */")
        lines.append("    free(payload);")
        lines.append("    return 0;")
    else:
        lines.append("    char payload[72]; memset(payload, 'A', 72); payload[72] = '\\0'; fwrite(payload, 1, 72, stdout); return 0;")
    lines.append("}")
    return lines


def _template_format_string(chain: ReasoningChain, model: dict | None) -> list[str]:
    """格式化字符串漏洞 PoC 模板（占位符由 model 填充）。"""
    fmt_count = (model or {}).get("fmt_count", 10)
    fmt_placeholders = "%p." * min(fmt_count, 20)
    lines = [
        "/* Auto-generated PoC: format_string */",
        f"/* Target: {chain.target_description} */",
        "#include <stdio.h>",
        "#include <stdlib.h>",
        "int main(void) {",
        "    char payload[256];",
        f'    snprintf(payload, sizeof(payload), "{fmt_placeholders}");',
        "    printf(\"%s\\n\", payload);",
        "    return 0;",
        "}",
    ]
    return lines


def _template_integer_overflow(chain: ReasoningChain, model: dict | None) -> list[str]:
    """整数溢出 PoC 模板。"""
    size_val = (model or {}).get("size", 0xFFFFFFFF)
    lines = [
        "/* Auto-generated PoC: integer_overflow */",
        f"/* Target: {chain.target_description} */",
        "#include <stdio.h>",
        "#include <stdlib.h>",
        "int main(void) {",
        f"    size_t size = {size_val}U;",
        "    printf(\"size: %zu\\n\", size);",
        "    return 0;",
        "}",
    ]
    return lines


def generate_poc_c(
    chain: ReasoningChain,
    model: dict | None,
    output_path: Path | None = None,
    vulnerability_type: str | None = None,
) -> str:
    """
    根据推理链、SMT 模型与漏洞类型选择模板生成 C 语言 PoC（技术报告 §4.4）。
    """
    vuln = (vulnerability_type or chain.vulnerability_type or "").strip().lower() or VULN_BUFFER_OVERFLOW
    if vuln == VULN_FORMAT_STRING:
        line_list = _template_format_string(chain, model)
    elif vuln == VULN_INTEGER_OVERFLOW:
        line_list = _template_integer_overflow(chain, model)
    else:
        line_list = _template_buffer_overflow(chain, model)
    code = "\n".join(line_list)
    if output_path:
        output_path = Path(output_path)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(code, encoding="utf-8")
    return code


def generate_poc_payload_file(model: dict | None, output_path: Path | None = None) -> bytes:
    """生成原始 payload 字节（如用于管道或文件输入）；长度与 PoC C 代码一致。"""
    if not model:
        return b"A" * 72
    buf_size = _model_int(model, BUFFER_SIZE_KEYS, 64)
    length = _payload_len_from_model(model, buf_size)
    return b"A" * length


def generate_poc_python_driver(
    target_source_path: Path | None,
    payload_path: Path,
    model: dict | None,
    output_script_path: Path,
    work_dir: Path,
) -> str:
    """
    生成可执行的 Python 驱动脚本（技术报告 §4.4）：编译目标程序、构造输入、执行并以 payload 为 stdin。
    """
    compiler = shutil.which("gcc") or shutil.which("gcc.exe") or shutil.which("clang") or "gcc"
    target_bin = "target_bin" if not output_script_path.suffix else output_script_path.with_suffix("") / "target_bin"
    lines = [
        "#!/usr/bin/env python3",
        "# Auto-generated PoC driver: compile target, feed payload, run.",
        "import subprocess",
        "import sys",
        "from pathlib import Path",
        "",
        "work_dir = Path(r'" + str(work_dir).replace("\\", "\\\\") + "')",
        "payload_path = work_dir / 'payload.bin'",
        "target_source = " + repr(str(target_source_path) if target_source_path else "None"),
        "",
        "def main():",
        "    if target_source and Path(target_source).exists():",
        "        subprocess.run(['" + compiler + "', '-o', str(work_dir / 'target_bin'), target_source], cwd=work_dir, check=True)",
        "        exe = work_dir / 'target_bin'",
        "    else:",
        "        exe = work_dir / 'poc_main'",
        "        subprocess.run(['" + compiler + "', '-o', str(exe), str(work_dir / 'poc_main.c')], cwd=work_dir, check=True)",
        "    payload = payload_path.read_bytes()",
        "    p = subprocess.run([str(exe)], input=payload, capture_output=True, timeout=30, cwd=work_dir)",
        "    print('return code:', p.returncode)",
        "    if p.stderr:",
        "        print('stderr:', p.stderr.decode(errors='replace'))",
        "    return p.returncode",
        "",
        "if __name__ == '__main__':",
        "    sys.exit(main())",
    ]
    code = "\n".join(lines)
    output_script_path.parent.mkdir(parents=True, exist_ok=True)
    output_script_path.write_text(code, encoding="utf-8")
    return code


class PoCGenerator:
    """统一 PoC 生成入口（技术报告 §4.4：模板 + 驱动脚本）。"""

    def __init__(self, work_dir: Path | None = None):
        from config import SANDBOX_WORK_DIR
        self.work_dir = Path(work_dir or SANDBOX_WORK_DIR)

    def generate(self, chain: ReasoningChain, model: dict | None) -> tuple[str, bytes]:
        """返回 (C 代码, payload 字节)。"""
        c_path = self.work_dir / "poc_main.c"
        p_path = self.work_dir / "payload.bin"
        self.work_dir.mkdir(parents=True, exist_ok=True)
        code = generate_poc_c(chain, model, c_path, chain.vulnerability_type)
        payload = generate_poc_payload_file(model, p_path)
        if p_path:
            p_path.write_bytes(payload)
        return code, payload

    def generate_driver_script(
        self,
        chain: ReasoningChain,
        model: dict | None,
        target_source_path: Path | None = None,
    ) -> Path:
        """生成并返回 Python 驱动脚本路径。"""
        self.work_dir.mkdir(parents=True, exist_ok=True)
        self.generate(chain, model)
        script_path = self.work_dir / "run_poc.py"
        generate_poc_python_driver(
            target_source_path,
            self.work_dir / "payload.bin",
            model,
            script_path,
            self.work_dir,
        )
        return script_path
