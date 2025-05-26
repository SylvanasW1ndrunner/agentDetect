import os

class Config:
    # ========== OpenAI 配置 ==========
    OPENAI_API_KEY = os.getenv("OPENAI_API_KEY", "sk-ZSbhPXfdNtSgyBoLajBmL2rm8HKg5nfOF7b191s6SRYLGWuc")
    OPENAI_API_BASE = "https://chatapi.zjt66.top/v1"
    OPENAI_EMBEDDING_MODEL = "text-embedding-3-large"
    OPENAI_COMPLETION_MODEL = "gpt-4o"
    OPENAI_JUDGE_MODEL = "gpt-4o"

    # ========== 知识库配置 ==========
    BASE_DIR = os.path.dirname(os.path.abspath(__file__))
    PATTERN_DIR = os.path.join(BASE_DIR, "knowledge_base", "pattern")
    CODE_EXAMPLE_DIR = os.path.join(BASE_DIR, "knowledge_base", "codeExample")
    FAISS_INDEX_DIR = os.path.join(BASE_DIR, "faiss_indexes")
    DEFAULT_RETRIEVAL_TOP_K = 5

    PATTERN_INDEX_NAME = "vulnerability_patterns"
    CODE_EXAMPLE_INDEX_NAME = "code_examples"
    # ========== Embedding 配置 ==========
    ##EMBEDDING_DIM = 1536  # 'text-embedding-ada-002' 输出维度

    # ========== 日志与调试 ==========
    LOG_LEVEL = "INFO"  # 可选: DEBUG / INFO / WARNING / ERROR
    ENABLE_LOGGING = True

    # ========== 安全配置 ==========
    VERIFY_API_CALL = True  # 是否在调用 OpenAI API 时添加验证逻辑
