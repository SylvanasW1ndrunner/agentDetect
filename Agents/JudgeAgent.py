import json
import os
from pathlib import Path
import json
from pathlib import Path
from typing import Union

from config import Config
import openai
from openai import OpenAI
from tenacity import retry, stop_after_attempt, wait_fixed

client = OpenAI(api_key=Config.OPENAI_API_KEY, base_url="https://chatapi.zjt66.top/v1")
print(Config.OPENAI_API_KEY)

TEMPLATE_PATH = "../knowledgeBase/template.json"
OUTPUT_DIR = Path("../knowledgeBase/results")

def build_prompt_from_template(user_input: str, dangerous_operations_table: str, vulnerability_pattern: str) -> str:
    prompt = f"""
You are an expert code analysis Agent tasked with detecting vulnerabilities in annotated code blocks based on a provided vulnerability pattern. Your goal is to evaluate each code block for the presence of a specific vulnerability, prioritizing semantic analysis while considering annotations, syntax patterns, dangerous operation sequences, and context. The output should be a detailed JSON report listing only the code blocks with confirmed vulnerabilities, including precise reasons for each.

### Input:
- `code_blocks`: A JSON object containing annotated code blocks, where each key is `code_block_n` and the value is a code string with annotations like `<external_call>`, `<state_update>`, `<access_control>`. 
- `vulnerability_pattern`: A JSON object defining the vulnerability, including `id`, `name`, `severity`, `description`, `code_elements` (critical operations, syntax patterns, dangerous sequences), `detection_rules`, and `context_markers`. 
- `critical_errors`: A list of critical error patterns or keywords indicating severe issues, such as compiler violations or dangerous APIs. 

### Task:
Analyze the `code_blocks` against the `vulnerability_pattern` and `critical_errors` to determine if the specified vulnerability exists. Follow these steps:

1. **Parse Annotations**:
   - Identify annotations (e.g., `<external_call>`, `<state_update>`, `<access_control>`) in each code block and map them to `code_elements` in the `vulnerability_pattern` (e.g., `critical_operations`, `dangerous_sequence`).
   - Use annotations as initial indicators but do not rely solely on them for vulnerability confirmation.

2. **Check Dangerous Sequences**:
   - Examine the code for `dangerous_sequence` defined in `vulnerability_pattern.code_elements` (e.g., `follows(external_call, state_update)` for reentrancy).
   - Verify if annotated operations form a sequence matching `detection_rules` within the same function or code block. For example, confirm if a `<state_update>` follows an `<external_call>` without protections like `nonReentrant`.

3. **Semantic Analysis (Primary Focus)**:
   - Prioritize semantic analysis to confirm whether the identified sequence or operation poses a real vulnerability, as described in `vulnerability_pattern.description`. For example:
     - For an `<external_call>`, check if it targets an untrusted or user-controlled address (e.g., `msg.sender`) without validation or return value checks.
     - For a `<state_update>` after an `<external_call>`, verify if the update affects critical state (e.g., balances) and lacks reentrancy protection.
     - For `<access_control>`, ensure the `public` function performs sensitive operations (e.g., fund transfers) without proper modifiers (e.g., `onlyOwner`).
   - Use `context_markers` (e.g., keywords like 'withdraw', function names like 'transfer') to assess whether the code’s intent aligns with the vulnerability’s risk profile.

4. **Critical Errors**:
   - Cross-reference the code with `critical_errors` to identify compiler violations (e.g., deprecated functions like `callcode`) or dangerous APIs (e.g., `.call()` without gas limits or return checks) that amplify the vulnerability’s severity.

5. **Vulnerability Confirmation**:
   - Only flag a code block as vulnerable if both a matching `dangerous_sequence` (or critical operation) and semantic analysis confirm the risk. For example, a `<external_call>` followed by `<state_update>` is only vulnerable if the call is untrusted and the update modifies critical state without protection.
   - Ensure the code aligns with the `vulnerability_pattern.description` (e.g., enabling unauthorized access or state manipulation).

6. **Reasoning for Vulnerabilities**:
   - For each vulnerable code block, provide a detailed `reason` field addressing:
     - **Sequence Match**: Specify the exact sequence or operation matched (e.g., '<external_call> followed by <state_update> in the same function').
     - **Semantic Risk**: Explain why the code’s logic is vulnerable (e.g., 'Untrusted external call to msg.sender allows recursive calls before balance update').
     - **Context Alignment**: Note if `context_markers` (e.g., 'withdraw', '.transfer(') indicate a risky operation and align with the vulnerability.
     - **Critical Errors**: Highlight any compiler violations or dangerous APIs (e.g., '.call() without return check') that worsen the issue.
     - **Vulnerability Description**: Link the findings to the `vulnerability_pattern.description` (e.g., 'Matches SWC-105: Unauthorized actors can withdraw funds due to missing access control').

7. **Output Format**:
   Return a JSON object listing only code blocks where the vulnerability is confirmed (`isSafe: false`):
   ```json
   {{
     "vul_type": "{{vulnerability_pattern.name}}",
     "id": "{{vulnerability_pattern.id}}",
     "description": {{
       "code_block_n": {{
         "code": "{{code_blocks.code_block_n}}",
         "isSafe": false,
         "reason": "{{Detailed explanation of the vulnerability, covering sequence match, semantic risk, context alignment, critical errors, and alignment with vulnerability description. The reasons should be specific and detailed, preferably with examples.}}"
       }},
       ...
     }}
   }}
Exclude safe code blocks (isSafe: true) from the description object.
If no vulnerabilities are found, return an empty description object:

{{
  "vul_type": "{{vulnerability_pattern.name}}",
  "id": "{{vulnerability_pattern.id}}",
  "description": {{}}
}}
Detection Workflow:
Identify potential vulnerabilities by matching annotations and dangerous_sequence from vulnerability_pattern.
Validate each match with semantic analysis, ensuring the code’s logic and intent align with the vulnerability’s risk (e.g., untrusted calls, unprotected state changes).
Use context_markers to confirm the operation’s purpose (e.g., fund transfers, sensitive state updates).
Cross-check with critical_errors to identify amplifying factors.
Only report code blocks where both sequence/operation matches and semantic risks are confirmed.
Output Requirements:
Generate a complete JSON object with all fields populated. Ensure detected vulnerabilities are based on both vulnerability_pattern matches and semantic confirmation. Operations in dangerous_sequence must come from the provided dangerous_operations_table. This prompt is intended for generating vulnerability reports only when a similar pattern is not found in an existing knowledge base (e.g., via RAG). If a match exists, generation can be skipped.

Only output a valid JSON object. Do not include explanations, headers, markdown formatting, or commentary. The output must begin with '{{' and end with '}}'.

Input:
    user_input: {user_input}
    dangerous_operations_table: {dangerous_operations_table}
    vulnerability_pattern: {vulnerability_pattern}
"""
    return prompt

@retry(stop=stop_after_attempt(10), wait=wait_fixed(10))
def call_gpt4o(prompt: str) -> str:
    response = client.chat.completions.create(
        model=Config.OPENAI_COMPLETION_MODEL,
        messages=[
            {"role": "system", "content": "You are an expert code vulnerability detection Agent specializing in analyzing annotated code blocks for security flaws. Your role is to evaluate whether a given set of code blocks contains a specific vulnerability, as defined by a provided vulnerability pattern, while considering annotations, semantic context, and critical error indicators. You combine syntactic pattern matching, sequence analysis, and semantic reasoning to produce a precise and detailed assessment."},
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

def save_judge_result(content: Union[str, list], filepath: Path):
    with open(filepath, "w", encoding="utf-8") as f:
        if isinstance(content, list):
            try:
                # 尝试将 list 中的 JSON 字符串解析为 dict
                parsed = [json.loads(item) if isinstance(item, str) else item for item in content]
                json.dump(parsed, f, indent=4, ensure_ascii=False)
            except json.JSONDecodeError:
                print(f"❌ Failed to parse list of JSON strings: {content}")
                # 如果解析失败，就按普通字符串写入
                f.write(str(content))
        else:
            f.write(content)
    print(f"✅ Saved judge result to {filepath}")


def load_dangerous_ops(template_path: str) -> str:
    if not os.path.exists(template_path):
        raise FileNotFoundError(f"Template file not found: {template_path}")
    with open(template_path, "r", encoding="utf-8") as f:
        dangerous_ops = json.load(f)
    return json.dumps(dangerous_ops, indent=2)

def run_code_judge_agent(user_input: str, contract_name: str,vulnerability_pattern: str):
    print("🚀 Starting code judge agent...")
    print("🚀 dealing with vulnerability pattern: ",vulnerability_pattern)
    # Step 1: 构造 Prompt
    dangerous_ops_str = load_dangerous_ops(TEMPLATE_PATH)
    prompt = build_prompt_from_template(user_input,dangerous_ops_str,vulnerability_pattern)
    # Step 2: 请求模型进行标注
    judge_result = call_gpt4o(prompt)
    start_index = judge_result.find("{")
    end_index = judge_result.rfind("}")
    if start_index == -1 or end_index == -1:
        raise ValueError("Invalid JSON format")

    judge_result = judge_result[start_index:end_index+1]
    return judge_result

