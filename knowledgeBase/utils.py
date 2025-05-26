# knowledge_base/utils.py
import os
import json
from typing import List, Dict, Any, Optional
from langchain_core.documents import Document

def ensure_dir_exists(dir_path: str) -> None:
    """确保目录存在"""
    if not os.path.exists(dir_path):
        os.makedirs(dir_path, exist_ok=True)

def load_json_files(directory: str) -> List[Dict[str, Any]]:
    """从目录加载所有JSON文件"""
    result = []
    if not os.path.exists(directory):
        return result

    for filename in os.listdir(directory):
        if filename.endswith('.json'):
            file_path = os.path.join(directory, filename)
            with open(file_path, 'r', encoding='utf-8') as f:
                try:
                    data = json.load(f)
                    result.append(data)
                except json.JSONDecodeError:
                    print(f"解析JSON文件出错: {file_path}")
    return result

def save_json_file(data: Dict[str, Any], directory: str, filename: Optional[str] = None) -> str:
    """将数据保存为JSON文件"""
    ensure_dir_exists(directory)

    if filename is None:
        # 生成默认文件名
        id_value = data.get('id', 'unknown')
        filename = f"{id_value}.json"

    file_path = os.path.join(directory, filename)
    with open(file_path, 'w', encoding='utf-8') as f:
        json.dump(data, f, indent=2, ensure_ascii=False)

    return file_path

def format_list_items(items: List[str]) -> str:
    """将列表项格式化为字符串"""
    if not items:
        return ""
    return ", ".join(items)

def safe_get(data: Dict[str, Any], key: str, default_value: Any = "") -> Any:
    """安全获取字典中的值"""
    return data.get(key, default_value)

def get_document_type(document: Document) -> str:
    """获取文档类型"""
    if not document or not hasattr(document, 'metadata'):
        return "unknown"
    return document.metadata.get("type", "unknown")