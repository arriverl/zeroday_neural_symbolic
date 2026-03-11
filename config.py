# 神经-符号 0-Day 框架配置
import os
from pathlib import Path

# 项目根目录
PROJECT_ROOT = Path(__file__).resolve().parent
# 从 .env 加载环境变量（便于配置 DEEPSEEK_API_KEY 等）
try:
    from dotenv import load_dotenv
    load_dotenv(PROJECT_ROOT / ".env")
except ImportError:
    pass

# LLM 配置（可替换为本地模型或其它 API）
LLM_PROVIDER = os.getenv("ZERODAY_LLM_PROVIDER", "openai")  # openai | openai_compatible | deepseek
OPENAI_API_KEY = os.getenv("OPENAI_API_KEY", "")
OPENAI_BASE_URL = os.getenv("OPENAI_BASE_URL", "")  # 兼容接口时使用
LLM_MODEL = os.getenv("ZERODAY_LLM_MODEL", "gpt-4o-mini")  # 长链推理建议 gpt-4o / deepseek-reasoner

# DeepSeek 专用：若设置 DEEPSEEK_API_KEY，将自动使用 DeepSeek 接口与模型
DEEPSEEK_API_KEY = os.getenv("DEEPSEEK_API_KEY", "sk-6aa80d285a3f4f4d8a70e7535f4a6f14")
DEEPSEEK_BASE_URL = os.getenv("DEEPSEEK_BASE_URL", "https://api.deepseek.com")
DEEPSEEK_MODEL = os.getenv("DEEPSEEK_MODEL", "deepseek-chat")  # 长链推理可用 deepseek-reasoner
if DEEPSEEK_API_KEY:
    OPENAI_API_KEY = OPENAI_API_KEY or DEEPSEEK_API_KEY
    OPENAI_BASE_URL = OPENAI_BASE_URL or DEEPSEEK_BASE_URL
    LLM_MODEL = os.getenv("ZERODAY_LLM_MODEL") or DEEPSEEK_MODEL

# 推理-验证循环
MAX_ALIGNMENT_ROUNDS = int(os.getenv("ZERODAY_MAX_ROUNDS", "5"))
REASONING_CHAIN_MAX_STEPS = 20

# SMT 求解
SMT_TIMEOUT_MS = 30_000
Z3_SEED = 0
# 最小 PoC 合成：可满足时最小化目标变量（如 len_input）
SMT_MINIMAL_POC = os.getenv("ZERODAY_MINIMAL_POC", "1").strip().lower() in ("1", "true", "yes")
SMT_MINIMIZE_VAR = os.getenv("ZERODAY_MINIMIZE_VAR", "len_input")  # 最小化该变量以得到最小攻击面

# NL2SMT 桥接：是否用 LLM 将自然语言约束规范化后再解析（创新点 3）
USE_NL2SMT = os.getenv("ZERODAY_USE_NL2SMT", "1").strip().lower() in ("1", "true", "yes")

# 沙箱
SANDBOX_TIMEOUT_SEC = 10
SANDBOX_WORK_DIR = PROJECT_ROOT / "sandbox_runs"

# 回溯控制器反馈记忆条数
BACKTRACK_FEEDBACK_MEMORY_MAX = int(os.getenv("ZERODAY_FEEDBACK_MEMORY", "20"))

# 是否输出详细日志（对齐轮次、NL2SMT 跳过等）
VERBOSE = os.getenv("ZERODAY_VERBOSE", "0").strip().lower() in ("1", "true", "yes")
