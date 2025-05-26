import json
import os
from pathlib import Path

from config import Config
import openai
from openai import OpenAI
from tenacity import retry, stop_after_attempt, wait_fixed

client = OpenAI(api_key=Config.OPENAI_API_KEY, base_url="https://chatapi.zjt66.top/v1")
print(Config.OPENAI_API_KEY)

TEMPLATE_PATH ="../knowledgeBase/template.json"
PROMPT_PATH = "../prompts/codeAnnotate.txt"
OUTPUT_DIR = Path("../knowledgeBase/codeAnnotations")

def build_prompt_from_template(user_input: str, dangerous_operations_table: str) -> str:
    prompt = f"""
Please process the smart contract source code provided in JSON format and annotate each line in the code blocks for potential high-risk operations based on the dangerous operations table {dangerous_operations_table}. The input is a JSON object containing code blocks, and the output should be a JSON object with the same structure, where only lines with confirmed high-risk operations are prefixed with `<danger_ops>` (replacing `danger_ops` with the specific operation type, e.g., `<external_call>`, `<state_update>`). Lines without high-risk operations remain unmarked.

### Annotation Rules
1. **Line-by-Line Analysis with Semantic Validation**  
   For each line in a code block, evaluate if it matches an operation in the dangerous operations table {dangerous_operations_table}. Confirm the operation is high-risk by analyzing its semantic context (e.g., verify if an external call targets an untrusted address or if a state update follows an unprotected call). Only prefix the line with `<danger_ops>` (e.g., `<external_call>`) if the operation is confirmed high-risk. Lines with benign operations (e.g., safe state updates or validated inputs) remain unchanged.

2. **Context-Aware Semantic Analysis**  
   Analyze the surrounding code within the same function or code block to determine the risk level of an operation. For example:
   - An `external_call` is high-risk only if it targets an untrusted or user-controlled address (e.g., `msg.sender.call()`) without proper validation or return value checks.
   - A `state_update` is high-risk only if it occurs after an external call without reentrancy protection (e.g., `nonReentrant` modifier).
   - An `untrusted_data` operation is high-risk only if the input is user-controlled and lacks sufficient validation (e.g., range checks or whitelisting).
   Use Solidity syntax and semantics (e.g., function visibility, modifiers, or variable scope) to guide the risk assessment.

3. **Sequence-Based Operation Detection**  
   For high-risk operations involving sequences (e.g., reentrancy as `follows(external_call, state_update)`), track operations across lines within the same function or code block. Annotate only if the sequence confirms a high-risk pattern, such as an external call followed by a state update without reentrancy protection. Mark each relevant line with its specific operation type (e.g., `<external_call>`, `<state_update>`).

4. **Preserve Code Structure**  
   Maintain the exact content of each line, only adding `<danger_ops>` before lines with confirmed high-risk operations. Do not modify the code itself or the JSON structure of the input.

5. **Avoid Over-Matching**  
   Do not annotate operations that match the dangerous operations table but are safe in context. For example:
   - A `require(input > 0)` is not high-risk if `input` is derived from a trusted source or sufficiently validated.
   - A `public` function is not high-risk if it lacks sensitive operations or uses proper access control.
   - A `state_update` is not high-risk if it occurs in a private function or is protected by reentrancy guards.

### Input Format
The input is a JSON object where each key is a code block identifier (e.g., `code_block_1`), and each value is a string containing multiple lines of Solidity code separated by `\\n`. Example:
{{
    "code_block_1": "line1\\nline2\\n...",
  "code_block_2": "line1\\nline2\\n..."
}}

### Output Format
Return a valid JSON object with the same keys as the input, where each value is a string containing the annotated code block. Only lines with confirmed high-risk operations are prefixed with `<danger_ops>`. Lines without high-risk operations remain unchanged. Example:
{{
    "code_block_1": "line1\\n<external_call>line2\\n...",
  "code_block_2": "<state_update>line1\\nline2\\n..."
}}

Assuming dangerous operations include:
- `access_control`: "function() public { {...} } without proper access control for sensitive operations"
- `untrusted_data`: "require(input > 0) with unvalidated user-controlled input"
- `external_call`: "call(address, uint256) to an untrusted or user-controlled address without validation"
- `state_update`: "stateVariable = value after an external call without reentrancy protection"

### Notes for Accurate Annotation
- Use the dangerous operations table to identify candidate operations, but confirm risk via semantic analysis.
- For `access_control`, verify if the `public` function performs sensitive operations (e.g., state changes or fund transfers) without modifiers like `onlyOwner`.
- For `untrusted_data`, check if the input (e.g., `amount`) is user-controlled and lacks validation beyond trivial checks (e.g., `> 0`).
- For sequence-based risks like reentrancy, confirm the absence of protections (e.g., `nonReentrant` or checks-effects-interactions pattern).

### Output Requirements
Generate a complete JSON object with all fields populated. Ensure annotations reflect only high-risk operations based on both the dangerous operations table and semantic context. This prompt is intended for generating annotations only when a similar pattern is not found in an existing knowledge base (e.g., via RAG). If a match exists, generation can be skipped.

Only output a valid JSON object. Do not include explanations, headers, markdown formatting, or commentary. The output must begin with '{' and end with '}'.

### Here is the input:
{user_input}
"""
    return prompt

@retry(stop=stop_after_attempt(10), wait=wait_fixed(10))
def call_gpt4o(prompt: str) -> str:
    response = client.chat.completions.create(
        model=Config.OPENAI_COMPLETION_MODEL,
        messages=[
            {"role": "system", "content": "You are a Solidity smart contract code annotation assistant."},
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

def save_annotation_result(content: str, filepath: Path):
    with open(filepath, "w", encoding="utf-8") as f:
        f.write(content)
    print(f"✅ Saved annotation result to {filepath}")

def load_dangerous_ops(template_path: str) -> str:
    if not os.path.exists(template_path):
        raise FileNotFoundError(f"Template file not found: {template_path}")
    with open(template_path, "r", encoding="utf-8") as f:
        dangerous_ops = json.load(f)
    return json.dumps(dangerous_ops, indent=2)

def run_code_annotate_agent(user_input: str, contract_name: str):
    print("🚀 Starting code annotation agent...")

    # Step 1: 构造 Prompt
    dangerous_ops_str = load_dangerous_ops(TEMPLATE_PATH)
    prompt = build_prompt_from_template(user_input,dangerous_ops_str)
    # Step 2: 请求模型进行标注
    annotation_result = call_gpt4o(prompt)
    start_index = annotation_result.find("{")
    end_index = annotation_result.rfind("}")
    if start_index == -1 or end_index == -1:
        print("❌ Failed to parse annotation result")
        return
    annotation_result = annotation_result[start_index:end_index+1]
    # Step 3: 保存结果
    filepath = get_next_filename(OUTPUT_DIR, contract_name)
    save_annotation_result(annotation_result, filepath)
    return annotation_result

