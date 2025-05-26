import json
import os
from pathlib import Path
from config import Config
import openai
from openai import OpenAI
from tenacity import retry, stop_after_attempt, wait_fixed

client = OpenAI(api_key=Config.OPENAI_API_KEY, base_url="https://chatapi.zjt66.top/v1")
print(Config.OPENAI_API_KEY)

PROMPT_PATH = "../prompts/codeSplit.txt"
OUTPUT_DIR = Path("../knowledgeBase/codeBlocks")

def build_prompt_from_template( user_input: str) -> str:
    prompt = f"""
Please divide the Solidity smart contract source code into meaningful code blocks based on control flow, variable association, and contract structure. The input is a complete contract, not just a single function.

Phase 1: Structural Splitting
First, split the contract into high-level structural code blocks. These may include:

State variable declarations

Constructor

Modifier definitions

Function definitions (including fallback and receive)

Event definitions

Structs, enums, or other top-level declarations

Each of these should be treated as an independent code block.

Phase 2: Functional Code Block Splitting
Within each function or modifier body, further divide the logic into fine-grained code blocks using the following rules:

Control Flow Continuity
Statements within a block must follow a continuous execution path. Do not include multiple branches (if/else), loops (for/while), or jumps (return/revert/require failure) in the same block. Each control flow branch or loop body forms a separate block.

Control Flow Context
Keep control structures (e.g., the require condition and the code that follows it) in the same block if not interrupted by branches or jumps.

Variable Association
Group statements that operate on the same variable (assignment, reading, computation) into one block. Statements unrelated to the variable should go into separate blocks.

Data Context
Always include relevant definitions, initializations, or inputs of a variable within the same block where the variable is used.

Logical Unit Integrity
Each code block should represent a complete logical unit: a single step, branch, loop, or validation logic. Avoid mixing unrelated logic.

Isolate Unrelated Code
Any code that is structurally or contextually unrelated to the current block should be placed in a separate block.

Output Format
Please output only a valid JSON object. Each key should be "code_block_N" (e.g., code_block_1, code_block_2, ...), and each value should be a Solidity code block as a string.

Example output format:
{{
    "code_block_1": "solidity code...",
  "code_block_2": "solidity code...",
  "code_block_3": "solidity code..."
}}

###input:
{user_input}
"""
    return prompt

@retry(stop=stop_after_attempt(10), wait=wait_fixed(10))
def call_gpt4o(prompt: str) -> str:
    response = client.chat.completions.create(
        model=Config.OPENAI_COMPLETION_MODEL,
        messages=[
            {"role": "system", "content": "You are a Solidity smart contract code expert."},
            {"role": "user", "content": prompt}
        ],
        temperature=0,
    )
    print(response)
    return response.choices[0].message.content

def get_next_filename(output_dir: Path, contract_name: str) -> Path:
    base_name = f"{contract_name}"
    existing = list(output_dir.glob(f"{base_name}*.json"))

    if not existing:
        return output_dir / f"{base_name}.json"

    suffix = 1
    while (output_dir / f"{base_name}_{suffix}.json").exists():
        suffix += 1

    return output_dir / f"{base_name}_{suffix}.json"


def save_split_result(content: str, filepath: Path):
    with open(filepath, "w", encoding="utf-8") as f:
        f.write(content)
    print(f"✅ Saved code split result to {filepath}")

def run_code_split_agent(user_input: str,contractName: str):
    print("🚀 Starting code split agent...")

    # Step 1: 查询是否已有分块结果
    # if split_kb.is_similar_split_exist(user_input):
    #     print("⚠️  Similar split result exists. Skipping generation.")
    #     return

    # Step 2: 构造 Prompt
    prompt = build_prompt_from_template(user_input)

    # Step 3: 请求模型进行分块
    split_result = call_gpt4o(prompt)
    start_index = split_result.find("{")
    end_index = split_result.rfind("}")
    split_result = split_result[start_index:end_index+1]
    # Step 4: 保存结果
    filepath = get_next_filename(OUTPUT_DIR,contractName)
    save_split_result(split_result, filepath)

    # Step 5: 添加到知识库索引
    print("✅ Code split result added to knowledge base.")
    return split_result
# 示例执行路径
