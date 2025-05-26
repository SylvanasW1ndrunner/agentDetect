# pattern_knowledge_base.py
import os
import json
from pathlib import Path
import faiss
import numpy as np
from openai import OpenAI, base_url
from config import Config

client = OpenAI(api_key=Config.OPENAI_API_KEY, base_url=Config.OPENAI_API_BASE)

class PatternKnowledgeBase:
    def __init__(self, base_path="../knowledgeBase/pattern"):
        self.base_path = Path(base_path)
        self.index_path = self.base_path / "index.faiss"
        self.mapping_path = self.base_path / "mapping.json"
        self.embeddings = []
        self.id_mapping = []
        self.index = None

        self._load_or_create_index()

    def _embed_text(self, text: str) -> np.ndarray:
        response = client.embeddings.create(
            model=Config.OPENAI_EMBEDDING_MODEL,
            input=[text]
        )
        return np.array(response.data[0].embedding, dtype=np.float32)

    def _load_or_create_index(self):
        if self.index_path.exists() and self.mapping_path.exists():
            self.index = faiss.read_index(str(self.index_path))
            with open(self.mapping_path, "r", encoding="utf-8") as f:
                self.id_mapping = json.load(f)
        else:
            self.index = None    # embedding dim
            self.id_mapping = []
            self._build_index_from_files()

    def _build_index_from_files(self):
        for file in self.base_path.glob("*.json"):
            with open(file, "r", encoding="utf-8") as f:
                text = f.read()
            vec = self._embed_text(text)
            vec = np.array(vec, dtype=np.float32).squeeze()
            print("index:",self.index)
            # 初始化 index（只做一次）
            if self.index is None:
                self.index = faiss.IndexFlatL2(vec.shape[0])

            if vec.shape[0] != self.index.d:
                raise ValueError(f"Embedding dim {vec.shape[0]} != index dim {self.index.d}")

            self.index.add(np.array([vec]))
            self.id_mapping.append(file.name)

        faiss.write_index(self.index, str(self.index_path))
        with open(self.mapping_path, "w", encoding="utf-8") as f:
            json.dump(self.id_mapping, f, indent=2)

    def is_similar_pattern_exist(self, user_input: str) -> bool:
        """
        Use LLM to determine whether the input is essentially covered by any existing vulnerability pattern in the knowledge base.
        """
        client = OpenAI(api_key=Config.OPENAI_API_KEY,base_url=Config.OPENAI_API_BASE)

        for file in self.base_path.glob("*.json"):
            with open(file, "r", encoding="utf-8") as f:
                pattern = json.load(f)

            # Construct prompt for LLM comparison
            prompt = f"""
    You are a smart contract security expert. Given the following user input and a known vulnerability pattern in JSON format, determine whether the input essentially falls under the same vulnerability type or category.
    
    Please answer only "Yes" or "No", followed by a short explanation.
    
    [User Input]
    {user_input}
    
    [Known Vulnerability Pattern]
    {json.dumps(pattern, ensure_ascii=False, indent=2)}
    
    Does the user input describe a vulnerability that is already covered by this known pattern?
    """

            response = client.chat.completions.create(
                model=Config.OPENAI_JUDGE_MODEL,
                messages=[
                    {"role": "system", "content": "You are a smart contract vulnerability expert."},
                    {"role": "user", "content": prompt}
                ],
                temperature=0.2
            )

            answer = response.choices[0].message.content.strip().lower()
            print(f"🧠 LLM judgment: {answer}")

            if answer.startswith("yes"):
                return True

        return False

    def add_pattern_to_index(self, pattern_json: str, filename: str):
        vec = self._embed_text(pattern_json)
        self.index.add(np.array([vec]))
        self.id_mapping.append(filename)
        faiss.write_index(self.index, str(self.index_path))
        with open(self.mapping_path, "w", encoding="utf-8") as f:
            json.dump(self.id_mapping, f, indent=2)

pb = PatternKnowledgeBase()
pb._load_or_create_index()