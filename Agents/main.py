import argparse
import json
import os
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path


from Agents import JudgeAgent
from Agents.AuditAgent import run_audit_agent
from Agents.CodeSplitGen import run_code_split_agent
from Agents.JudgeAgent import run_code_judge_agent
from Agents.MarkAgent import run_code_annotate_agent

codeblockPath = "../knowledgeBase/codeblocks"
annotationPath = "../knowledgeBase/codeAnnotations"
resultpath = "../knowledgeBase/results"


vul_pattern_path = "../knowledgeBase/pattern"
vul_pattern = []
def load_vul_pattern():
    for filename in os.listdir(vul_pattern_path):
        if filename.endswith('.json'):
            with open(os.path.join(vul_pattern_path, filename), 'r', encoding='utf-8') as f:
                vulnerability_pattern = json.load(f)
                vul_pattern.append(vulnerability_pattern)


def process_contract(contract_path):
    if not os.path.exists(contract_path):
        print(f"❌ 文件不存在：{contract_path}")
        return

    with open(contract_path, 'r', encoding='utf-8') as f:
        content = f.read()
        return content
        print(f"✅ 成功读取合约文件：{contract_path}")
        print("------ 合约内容预览 ------")
        print(content[:300])  # 仅预览前300字符

def main():
    path = Path(r"C:\Users\zkjg\PycharmProjects\newPaper\data\contracts\10\contracts\contracts\visor\Visor.sol")
    contract_name = Path(path).stem

    contract = process_contract(path)
    if  f"{contract_name}.json" in os.listdir(codeblockPath):
        print("✅ 代码块已存在，跳过分割")
        with open(os.path.join(codeblockPath, f"{contract_name}.json"), 'r', encoding='utf-8') as f:
            splitres = f.read()
    else:
        splitres = run_code_split_agent(contract, contract_name)
        if splitres is None:
            print("❌ 代码分割失败")
            return
    print("✅ 分割运行完成")
    if  f"{contract_name}.json" in os.listdir(annotationPath):
        with open(os.path.join(annotationPath, f"{contract_name}.json"), 'r', encoding='utf-8') as f:
            annotation_result = f.read()
    else:
        annotation_result = run_code_annotate_agent(splitres, contract_name)
        if annotation_result is None:
            print("❌ 标注失败")
    print("✅ 标注运行完成")

    if f"{contract_name}.json" in os.listdir(resultpath):
        with open (os.path.join(resultpath, f"{contract_name}.json"), 'r', encoding='utf-8') as f:
            res = f.read()
        print("✅ 判断结果已存在，跳过判断")
    else:

        load_vul_pattern()

        results = []

        with ThreadPoolExecutor(max_workers=5) as executor:
            futures = {
                executor.submit(run_code_judge_agent, annotation_result, contract_name, vp): vp
                for vp in vul_pattern
            }
            for future in as_completed(futures):
                try:
                    res = future.result()
                    start_index = res.find('{')
                    end_index = res.rfind('}')
                    if start_index == -1 or end_index == -1 or end_index <= start_index:
                        raise ValueError("无法找到有效的 JSON 部分")
                    json_str = res[start_index:end_index + 1]
                    results.append(json_str)
                except Exception as e:
                    print(f"Error processing pattern {futures[future]}: {e}")

        print("✅ 判断运行完成")
        filepath = JudgeAgent.get_next_filename(JudgeAgent.OUTPUT_DIR, contract_name)
        JudgeAgent.save_judge_result(results, filepath)
        print(f"✅ 保存判断结果到 {filepath}")
        with open(filepath, 'r', encoding='utf-8') as f:
            res = f.read()

    if f"{contract_name}_audit.json" in os.listdir(codeblockPath):
        print("✅ 代码块已存在，跳过审计")
    else:
        run_audit_agent(res, contract, contract_name)
        print("✅ 审计报告生成成功！")

if __name__ == "__main__":
    main()
