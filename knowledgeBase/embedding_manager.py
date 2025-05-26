# knowledge_base/embedding_manager.py
from langchain_openai import OpenAIEmbeddings
from openai import base_url

import config

class EmbeddingManager:
    """嵌入模型管理器"""

    _instance = None

    @classmethod
    def get_instance(cls):
        """单例模式获取实例"""
        if cls._instance is None:
            cls._instance = cls()
        return cls._instance

    def __init__(self):
        """初始化嵌入模型"""
        self.embedding_model = OpenAIEmbeddings(
            base_url = config.Config.OPENAI_API_BASE,
            model=config.Config.OPENAI_EMBEDDING_MODEL,
            openai_api_key=config.Config.OPENAI_API_KEY
        )

    def get_embeddings(self):
        """获取嵌入模型"""
        return self.embedding_model