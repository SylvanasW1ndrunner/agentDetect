import json
import os
import os
import json
from pathlib import Path
from config import Config
import openai
from openai import OpenAI
from tenacity import retry, stop_after_attempt, wait_fixed
from knowledgeBase.patternBase import PatternKnowledgeBase
client = OpenAI(api_key=Config.OPENAI_API_KEY,base_url="https://chatapi.zjt66.top/v1")
print(Config.OPENAI_API_KEY)

TEMPLATE_PATH = "../knowledgeBase/template.json"
OUTPUT_DIR = Path("../knowledgeBase/pattern")

def load_dangerous_ops(template_path: str) -> str:
    if not os.path.exists(template_path):
        raise FileNotFoundError(f"Template file not found: {template_path}")
    with open(template_path, "r", encoding="utf-8") as f:
        dangerous_ops = json.load(f)
    return json.dumps(dangerous_ops, indent=2)


def build_prompt_from_template(dangerous_ops: str, user_input: str) -> str:
    prompt = f"""Please generate a JSON object representing a smart contract vulnerability pattern based on the provided input, which may be either an SWC definition, a code snippet, or a textual description of a vulnerability. The JSON should include the following fields: id, name, severity, description, code_elements, detection_rules, and context_markers. Ensure that all operations listed in the dangerous_sequence field are strictly from the provided list of dangerous operations.

### List of Dangerous Operations:
{dangerous_ops}

### Input:
{user_input}

### Steps:
1. **Identify the Vulnerability Type**: Extract or infer the vulnerability name from the input, e.g., 'Reentrancy'. For an SWC definition, use its title; for a code snippet or description, analyze the content to determine the vulnerability type.
2. **Generate ID**: Create a unique identifier based on the vulnerability type, e.g., 'RE-001' for 'Reentrancy', or use the SWC number like 'SWC-101'.
3. **Determine Severity**: Assess the severity based on the vulnerability type and input details. Possible values are 'critical', 'high', 'medium', or 'low'. For example, Reentrancy is typically 'critical'.
4. **Extract Description**: Derive or summarize the vulnerability description from the input. For an SWC definition, use its Description field; for a code snippet or textual description, generate a concise explanation based on the content.
5. **Identify code_elements**:
    - **critical_operations**: Identify key operations involved, e.g., ['external_call', 'state_update'].
    - **syntax_patterns**: Determine syntax patterns, e.g., ['external_call -> state_update'].
    - **dangerous_sequence**: Define the sequence of dangerous operations, e.g., ['balance_check', 'external_call', 'state_update'], ensuring all operations are from the provided list.
6. **Set detection_rules**: Create detection rules based on the dangerous_sequence, e.g., [{{'pattern': 'follows(external_call, state_update)', 'threshold': 0.8}}].
7. **Determine context_markers**:
    - **keywords**: Extract relevant keywords, e.g., ['send', 'transfer', 'call', 'value', 'balance'].
    - **functions**: Identify related functions, e.g., ['withdraw', 'transfer'].
    - **api_calls**: Identify related API calls, e.g., ['.call{{value:', '.transfer('].

### Output Requirements:
Generate a complete JSON object with all fields populated. Ensure that the operations in dangerous_sequence are exclusively from the provided list of dangerous operations. Note: This prompt is intended for generating a new vulnerability pattern only when a similar pattern is not found in an existing knowledge base (e.g., via RAG). If a match exists, generation can be skipped.

Only output a valid JSON object. Do not include any explanation, headers, markdown formatting, or commentary. The output must begin with '{' and end with '}'.Respond with the JSON object only, without any markdown code block or explanation.

### Example 1 (SWC Definition):
**Input:**
SWC-101: Reentrancy
Description: Functions that send Ether to external addresses can be exploited if they do not prevent reentrancy.

**Output:**
{{
  "id": "RE-001",
  "name": "Reentrancy",
  "severity": "critical",
  "description": "Functions that send Ether to external addresses can be exploited if they do not prevent reentrancy.",
  "code_elements": {{
    "critical_operations": ["external_call", "state_update"],
    "syntax_patterns": ["external_call -> state_update"],
    "dangerous_sequence": ["balance_check", "external_call", "state_update"]
  }},
  "detection_rules": [
    {{
      "pattern": "follows(external_call, state_update)",
      "threshold": 0.8
    }}
  ],
  "context_markers": {{
    "keywords": ["send", "transfer", "call", "value", "balance"],
    "functions": ["withdraw", "transfer"],
    "api_calls": [".call{{value:", ".transfer("]
  }}
}}

### Example 2 (Code Snippet):
**Input:**
function withdraw(uint256 amount) public {{
    require(balances[msg.sender] >= amount);
    msg.sender.call{{value: amount}}("");
    balances[msg.sender] -= amount;
}}

**Output:**
{{
  "id": "RE-002",
  "name": "Reentrancy",
  "severity": "critical",
  "description": "The contract performs an external call to transfer Ether before updating the sender's balance, allowing reentrancy attacks.",
  "code_elements": {{
    "critical_operations": ["external_call", "state_update"],
    "syntax_patterns": ["external_call -> state_update"],
    "dangerous_sequence": ["external_call", "state_update"]
  }},
  "detection_rules": [
    {{
      "pattern": "follows(external_call, state_update)",
      "threshold": 0.9
    }}
  ],
  "context_markers": {{
    "keywords": ["call", "value", "balance"],
    "functions": ["withdraw"],
    "api_calls": [".call{{value:"]
  }}
}}
"""
    return prompt

@retry(stop=stop_after_attempt(10), wait=wait_fixed(10))
def call_gpt4o(prompt: str) -> dict:
    response = client.chat.completions.create(
        model=Config.OPENAI_COMPLETION_MODEL,
        messages=[
            {"role": "system", "content": "You are a vulnerability pattern generation assistant."},
            {"role": "user", "content": prompt}
        ],
        temperature=0,
    )
    print(response)
    content = response.choices[0].message.content

    # try:
    #     return json.loads(content)
    # except json.JSONDecodeError as e:
    #     print("❌ Failed to parse JSON from model output.")
    #     print("Output was:", content)
    #     raise e
    return content

def get_next_filename(output_dir: Path) -> Path:
    existing = [f for f in output_dir.glob("*.txt")]
    next_id = len(existing) + 1
    return output_dir / f"{next_id}.txt"

def save_pattern(pattern: dict, filepath: Path):
    with open(filepath, "w", encoding="utf-8") as f:
        f.write(pattern)
    print(f"✅ Saved vulnerability pattern to {filepath}")


pattern_kb = PatternKnowledgeBase()
def run_pattern_agent(user_input: str):
    print("🚀 Starting pattern generation agent...")

    # Step 1: 查询知识库
    if pattern_kb.is_similar_pattern_exist(user_input):
        print("⚠️  Detected similar vulnerability pattern. Skipping generation.")
        return

    # Step 2: 生成 Prompt 和 JSON
    dangerous_ops_str = load_dangerous_ops(TEMPLATE_PATH)
    prompt = build_prompt_from_template(dangerous_ops_str, user_input)
    pattern_txt = call_gpt4o(prompt)

    # Step 3: 保存文件
    filepath = get_next_filename(OUTPUT_DIR)
    save_pattern(pattern_txt, filepath)

    # Step 4: 添加到知识库
    pattern_kb.add_pattern_to_index(pattern_txt, filepath.name)
    print("✅ New pattern added to knowledge base.")