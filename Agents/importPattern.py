import json
import os
from pathlib import Path
from typing import Dict, Any, List
import logging

# LangChain导入
from langchain.vectorstores import FAISS
from langchain_openai import OpenAIEmbeddings
from langchain.schema import Document
from langchain.text_splitter import RecursiveCharacterTextSplitter
from langchain.retrievers import BM25Retriever
from langchain.retrievers import EnsembleRetriever

from config import Config

# 设置日志
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

# 路径配置
PATTERN_DIR = Path("../knowledgeBase/pattern")
VECTOR_DB_PATH = "../knowledgeBase/vector_store"

# 初始化嵌入模型
embeddings = OpenAIEmbeddings(
    openai_api_key=Config.OPENAI_API_KEY,
    openai_api_base="https://chatapi.zjt66.top/v1"
)

def load_pattern_files() -> List[Dict[str, Any]]:
    """加载所有漏洞模式文件"""
    patterns = []

    if not PATTERN_DIR.exists():
        logger.error(f"Pattern directory not found: {PATTERN_DIR}")
        return patterns

    pattern_files = list(PATTERN_DIR.glob("*.json"))
    logger.info(f"Found {len(pattern_files)} pattern files")

    for file_path in pattern_files:
        try:
            with open(file_path, "r", encoding="utf-8") as f:
                content = f.read()

                # 尝试解析JSON
                try:
                    pattern_json = json.loads(content)
                    # 添加文件路径信息
                    pattern_json["file_path"] = str(file_path)

                    # 创建更丰富的内容，包含结构化信息
                    enriched_content = f"""
                    ID: {pattern_json.get('id', 'Unknown')}
                    Name: {pattern_json.get('name', 'Unknown')}
                    Severity: {pattern_json.get('severity', 'Unknown')}
                    Description: {pattern_json.get('description', 'No description')}
                    """

                    # 添加关键词和上下文标记
                    if 'context_markers' in pattern_json and 'keywords' in pattern_json['context_markers']:
                        keywords = pattern_json['context_markers']['keywords']
                        enriched_content += f"Keywords: {', '.join(keywords)}\n"

                    # 添加原始JSON
                    enriched_content += f"\nOriginal JSON: {content}"

                    patterns.append({
                        "content": enriched_content,
                        "metadata": pattern_json,
                        "file_path": str(file_path)
                    })
                except json.JSONDecodeError:
                    # 如果不是有效的JSON，仍然添加文本内容
                    logger.warning(f"File {file_path} is not a valid JSON. Adding as text.")
                    patterns.append({
                        "content": content,
                        "metadata": {"file_path": str(file_path)},
                        "file_path": str(file_path)
                    })
        except Exception as e:
            logger.error(f"Error loading file {file_path}: {str(e)}")

    return patterns

def create_documents(patterns: List[Dict[str, Any]]) -> List[Document]:
    """从模式创建文档对象"""
    documents = []

    for pattern in patterns:
        try:
            # 提取元数据
            metadata = {}
            if "metadata" in pattern and isinstance(pattern["metadata"], dict):
                # 从JSON中提取关键字段作为元数据
                for key in ["id", "name", "severity"]:
                    if key in pattern["metadata"]:
                        metadata[key] = pattern["metadata"][key]

                # 添加关键词作为元数据，便于过滤
                if "context_markers" in pattern["metadata"] and "keywords" in pattern["metadata"]["context_markers"]:
                    metadata["keywords"] = pattern["metadata"]["context_markers"]["keywords"]

            # 添加文件路径
            metadata["file_path"] = pattern["file_path"]

            # 创建文档
            doc = Document(
                page_content=pattern["content"],
                metadata=metadata
            )
            documents.append(doc)

        except Exception as e:
            logger.error(f"Error creating document for {pattern.get('file_path', 'unknown')}: {str(e)}")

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

def update_existing_vector_store(documents: List[Document]) -> FAISS:
    """更新现有向量存储"""
    try:
        if os.path.exists(VECTOR_DB_PATH):
            # 加载现有向量存储
            vector_store = FAISS.load_local(VECTOR_DB_PATH, embeddings)
            logger.info(f"Loaded existing vector store from {VECTOR_DB_PATH}")

            # 添加新文档
            vector_store.add_documents(documents)

            # 保存更新后的向量存储
            vector_store.save_local(VECTOR_DB_PATH)
            logger.info(f"Updated vector store saved to {VECTOR_DB_PATH}")

            return vector_store
        else:
            # 如果不存在，创建新的
            return build_vector_store(documents)

    except Exception as e:
        logger.error(f"Error updating vector store: {str(e)}")
        # 如果更新失败，尝试创建新的
        logger.info("Attempting to create new vector store...")
        return build_vector_store(documents)

def create_hybrid_retriever(documents: List[Document], vector_store: FAISS):
    """创建混合检索器，结合向量搜索和关键词搜索"""
    # 创建BM25检索器（基于关键词）
    bm25_retriever = BM25Retriever.from_documents(documents)
    bm25_retriever.k = 5  # 返回前5个结果

    # 创建向量检索器
    vector_retriever = vector_store.as_retriever(search_kwargs={"k": 5})

    # 创建混合检索器
    ensemble_retriever = EnsembleRetriever(
        retrievers=[bm25_retriever, vector_retriever],
        weights=[0.5, 0.5]
    )

    return ensemble_retriever

def test_retrieval(vector_store: FAISS, documents: List[Document]):
    """测试检索功能"""
    # 创建混合检索器
    hybrid_retriever = create_hybrid_retriever(documents, vector_store)

    # 测试查询
    test_queries = [
        "reentrancy vulnerability",
        "integer overflow",
        "access control",
        "unchecked return value"
    ]

    for query in test_queries:
        logger.info(f"\n--- Testing query: '{query}' ---")

        # 使用向量存储直接搜索
        logger.info("Vector search results:")
        vector_results = vector_store.similarity_search(query, k=3)
        for i, doc in enumerate(vector_results):
            logger.info(f"Result {i+1}: {doc.metadata.get('name', 'Unknown')} - {doc.metadata.get('id', 'Unknown')}")

        # 使用混合检索器
        logger.info("\nHybrid search results:")
        hybrid_results = hybrid_retriever.get_relevant_documents(query)
        for i, doc in enumerate(hybrid_results):
            logger.info(f"Result {i+1}: {doc.metadata.get('name', 'Unknown')} - {doc.metadata.get('id', 'Unknown')}")

        # 使用元数据过滤
        logger.info("\nFiltered search results:")
        # 提取查询中的关键词
        query_terms = query.lower().split()
        filtered_results = vector_store.similarity_search_with_relevance_scores(
            query,
            k=10,
            filter=lambda metadata: any(
                term in metadata.get("name", "").lower() or
                (isinstance(metadata.get("keywords", []), list) and
                 any(term in kw.lower() for kw in metadata.get("keywords", [])))
                for term in query_terms
            )
        )

        for i, (doc, score) in enumerate(filtered_results[:3]):
            logger.info(f"Result {i+1} (score: {score:.4f}): {doc.metadata.get('name', 'Unknown')} - {doc.metadata.get('id', 'Unknown')}")

def import_patterns_to_knowledge_base():
    """将漏洞模式导入到知识库"""
    logger.info("Starting import of vulnerability patterns to knowledge base...")

    # 加载模式文件
    patterns = load_pattern_files()
    logger.info(f"Loaded {len(patterns)} patterns")

    if not patterns:
        logger.warning("No patterns found to import")
        return

    # 创建文档
    documents = create_documents(patterns)
    logger.info(f"Created {len(documents)} documents")

    # 更新向量存储
    vector_store = update_existing_vector_store(documents)

    if vector_store:
        logger.info("Successfully imported patterns to knowledge base")
        # 测试检索
        test_retrieval(vector_store, documents)
    else:
        logger.error("Failed to import patterns to knowledge base")

if __name__ == "__main__":
    import_patterns_to_knowledge_base()