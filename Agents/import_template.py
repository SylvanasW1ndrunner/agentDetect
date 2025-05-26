import json
import os
from pathlib import Path
import logging
from typing import Dict, Any, List

# LangChain导入
from langchain.vectorstores import FAISS
from langchain_openai import OpenAIEmbeddings
from langchain.schema import Document

from config import Config

# 设置日志
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

# 路径配置
TEMPLATE_PATH = "../knowledgeBase/template.json"
VECTOR_DB_PATH = "../knowledgeBase/dangerous_ops_db"

# 初始化嵌入模型
embeddings = OpenAIEmbeddings(
    openai_api_key=Config.OPENAI_API_KEY,
    openai_api_base="https://chatapi.zjt66.top/v1"
)

def load_dangerous_operations() -> Dict[str, str]:
    """加载危险操作模板"""
    if not os.path.exists(TEMPLATE_PATH):
        raise FileNotFoundError(f"Template file not found: {TEMPLATE_PATH}")

    with open(TEMPLATE_PATH, "r", encoding="utf-8") as f:
        return json.load(f)

def create_operation_documents(dangerous_ops: Dict[str, str]) -> List[Document]:
    """从危险操作创建文档对象"""
    documents = []

    # 处理每个操作
    for op_name, op_description in dangerous_ops.items():
        try:
            # 创建丰富的文本内容
            content = f"""
            Operation Name: {op_name}
            Description: {op_description}
            """

            # 创建元数据
            metadata = {
                "name": op_name,
                "type": "dangerous_operation"
            }

            # 创建文档
            doc = Document(
                page_content=content,
                metadata=metadata
            )
            documents.append(doc)

        except Exception as e:
            logger.error(f"Error creating document for operation {op_name}: {str(e)}")

    # 创建一个包含所有操作的总览文档
    all_ops = [f"Operation: {name}\nDescription: {desc}" for name, desc in dangerous_ops.items()]
    overview_content = "# Dangerous Operations Overview\n\n" + "\n\n".join(all_ops)
    overview_doc = Document(
        page_content=overview_content,
        metadata={"name": "Dangerous Operations Overview", "type": "overview"}
    )
    documents.append(overview_doc)

    return documents

def build_vector_store(documents: List[Document]) -> FAISS:
    """构建向量存储"""
    if not documents:
        logger.warning("No documents to add to vector store")
        return None

    try:
        # 创建向量存储
        vector_store = FAISS.from_documents(documents, embeddings)

        # 保存向量存储
        vector_store.save_local(VECTOR_DB_PATH)
        logger.info(f"Vector store saved to {VECTOR_DB_PATH}")

        return vector_store

    except Exception as e:
        logger.error(f"Error building vector store: {str(e)}")
        return None

def test_dangerous_ops_retrieval(vector_store: FAISS):
    """测试危险操作检索"""
    test_queries = [
        "external call operations",
        "state update vulnerabilities",
        "unchecked transfer risks",
        "untrusted data handling"
    ]

    for query in test_queries:
        logger.info(f"\n--- Testing query: '{query}' ---")
        results = vector_store.similarity_search(query, k=3)

        for i, doc in enumerate(results):
            logger.info(f"Result {i+1}: {doc.metadata.get('name', 'Unknown')}")
            # 显示部分内容
            content_preview = doc.page_content.strip()[:150] + "..." if len(doc.page_content) > 150 else doc.page_content
            logger.info(f"Content: {content_preview}")

def import_dangerous_operations():
    """将危险操作导入到知识库"""
    logger.info("Starting import of dangerous operations to knowledge base...")

    try:
        # 加载危险操作
        dangerous_ops = load_dangerous_operations()
        logger.info(f"Loaded {len(dangerous_ops)} dangerous operations")

        # 创建文档
        documents = create_operation_documents(dangerous_ops)
        logger.info(f"Created {len(documents)} documents")

        # 构建向量存储
        vector_store = build_vector_store(documents)

        if vector_store:
            logger.info("Successfully imported dangerous operations to knowledge base")
            # 测试检索
            test_dangerous_ops_retrieval(vector_store)
        else:
            logger.error("Failed to import dangerous operations to knowledge base")

    except Exception as e:
        logger.error(f"Error importing dangerous operations: {str(e)}")

def create_retriever_for_dangerous_ops():
    """创建危险操作检索器"""
    if os.path.exists(VECTOR_DB_PATH):
        try:
            # 加载向量存储，设置允许反序列化
            vector_store = FAISS.load_local(
                VECTOR_DB_PATH,
                embeddings,
                allow_dangerous_deserialization=True  # 添加此参数
            )

            # 创建检索器
            retriever = vector_store.as_retriever(
                search_kwargs={"k": 5}
            )

            return retriever
        except Exception as e:
            logger.error(f"Error creating retriever: {str(e)}")

            # 如果加载失败，尝试重新创建向量存储
            logger.info("Attempting to recreate vector store...")
            dangerous_ops = load_dangerous_operations()
            documents = create_operation_documents(dangerous_ops)
            vector_store = build_vector_store(documents)

            if vector_store:
                return vector_store.as_retriever(search_kwargs={"k": 5})
            else:
                return None
    else:
        logger.error(f"Vector store not found at {VECTOR_DB_PATH}")
        return None

# 替代方案：使用内存中的检索器，避免序列化问题
class DangerousOperationsRetriever:
    """危险操作检索器，避免使用pickle序列化"""

    def __init__(self):
        self.dangerous_ops = load_dangerous_operations()
        self.embeddings = OpenAIEmbeddings(
            openai_api_key=Config.OPENAI_API_KEY,
            openai_api_base="https://chatapi.zjt66.top/v1"
        )
        self.documents = create_operation_documents(self.dangerous_ops)
        self.vector_store = FAISS.from_documents(self.documents, self.embeddings)

    def get_relevant_documents(self, query: str, k: int = 5):
        """获取与查询相关的文档"""
        return self.vector_store.similarity_search(query, k=k)

    def get_dangerous_operations_for_code(self, code_line: str, k: int = 3):
        """获取代码行可能的危险操作"""
        docs = self.get_relevant_documents(code_line, k=k)
        operations = []

        for doc in docs:
            op_name = doc.metadata.get("name")
            if op_name and op_name != "Dangerous Operations Overview":
                operations.append({
                    "name": op_name,
                    "description": doc.page_content.strip()
                })

        return operations

if __name__ == "__main__":
    # 导入危险操作到向量存储
    import_dangerous_operations()

    # 使用替代方案创建检索器
    logger.info("\n--- Testing in-memory retriever ---")
    retriever = DangerousOperationsRetriever()

    # 测试代码行
    test_code_lines = [
        "msg.sender.call{value: amount}(\"\");",
        "balances[msg.sender] -= amount;",
        "require(balances[msg.sender] >= amount);",
        "delegatecall(address(this), abi.encodeWithSignature(\"func()\"));"
    ]

    for code_line in test_code_lines:
        logger.info(f"\nAnalyzing code: {code_line}")
        operations = retriever.get_dangerous_operations_for_code(code_line)

        if operations:
            logger.info(f"Found {len(operations)} potential dangerous operations:")
            for i, op in enumerate(operations):
                logger.info(f"{i+1}. {op['name']}")
        else:
            logger.info("No dangerous operations detected")