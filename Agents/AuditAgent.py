import json
import os
from pathlib import Path
from typing import Union
import openai
from openai import OpenAI
from config import Config
from tenacity import retry, stop_after_attempt, wait_fixed
from reportlab.lib.pagesizes import A4
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak
)
from datetime import datetime
client = OpenAI(api_key=Config.OPENAI_API_KEY, base_url="https://chatapi.zjt66.top/v1")

TEMPLATE_PATH = "../knowledgeBase/template.json"
OUTPUT_DIR = Path("../knowledgeBase/reports")


def build_audit_prompt(detected_errors: str, contract_code: str) -> str:
    prompt = f"""
You are a professional smart contract audit Agent.

Your job is to generate a detailed audit report based on:
1. Error detection results provided by a previous vulnerability detection agent.
2. The original source code of the contract.

Please follow these steps strictly:

---

### Step 1: Validate Detected Errors
- For each error, determine whether the detection is reasonable based on the source code.If the reason is just a dangerous operation sequence, but semantic shows it is not vulnerable, remove the error.
- Remove false positives, and briefly explain why they are invalid if any.

### Step 2: Classify Error Levels
Here are the description for different error level:
    Critical:
        Definition: Issues causing immediate, severe damage like total fund loss, contract takeover, or permanent disruption. Exploitable with minimal effort.
        Examples: Reentrancy draining funds, missing access controls, unchecked external call failures.
        Impact: Catastrophic loss of funds or contract functionality.
        Explanation: Detail exploit ease and scale of damage (e.g., full fund drainage).
    High:
        Definition: Issues risking significant loss or disruption, exploitable under specific conditions or moderate effort.
        Examples: Weak signature verification, denial-of-service, logic errors enabling partial theft.
        Impact: Major financial loss or temporary operational failure.
        Explanation: Specify conditions for exploitation and extent of damage.
    Medium:
        Definition: Issues with moderate risk, requiring complex conditions or causing limited harm.
        Examples: Block timestamp reliance, integer overflows with checks, minor logic flaws.
        Impact: Limited financial loss or operational inconvenience.
        Explanation: Describe exploitation complexity and constrained impact.
    Low:
        Definition: Issues with minimal risk, unlikely to be exploited, or causing negligible harm.
        Examples: Unused variables, deprecated functions, minor gas inefficiencies.
        Impact: No significant security or functional harm.
        Explanation: Justify low risk due to difficulty or trivial consequences.


### Step 3: Output JSON Structure
- Return the final output in the following JSON format:

{{
  "vulnerabilities": [
    {{
      "title": "Reentrancy on withdraw()",
      "content": here are the codes in sourcecode，not your analyse or conclusion！！！！！！！！！,
      "severity": "High",
      "is_valid": true,
      "reason": "Combine your analysis with the reason item, modify the original reason item.",
      "recommendation": "Combine your analysis with the reason item, give a detailed solution",
    }}
  ]
}}

Only output a valid JSON object. Do not include markdown, extra commentary, or explanations. The output must start with '{{' and end with '}}'.

---

Here is the input:

**Detected Errors**:
{detected_errors}

**Contract Code**:
{contract_code}
"""
    return prompt


@retry(stop=stop_after_attempt(5), wait=wait_fixed(8))
def call_gpt4o(prompt: str) -> str:
    response = client.chat.completions.create(
        model=Config.OPENAI_COMPLETION_MODEL,
        messages=[
            {"role": "system", "content": "You are a smart contract vulnerability expert."},
            {"role": "user", "content": prompt}
        ],
        temperature=0,
    )
    return response.choices[0].message.content


def get_next_filename(output_dir: Path, contract_name: str) -> Path:
    base_name = f"{contract_name}_audit"
    existing = list(output_dir.glob(f"{base_name}*.json"))
    if not existing:
        return output_dir / f"{base_name}.json"

    suffix = 1
    while (output_dir / f"{base_name}_{suffix}.json").exists():
        suffix += 1
    return output_dir / f"{base_name}_{suffix}.json"


def save_audit_result(content: Union[str, dict], filepath: Path):
    with open(filepath, "w", encoding="utf-8") as f:
        if isinstance(content, dict):
            json.dump(content, f, indent=2, ensure_ascii=False)
        else:
            try:
                parsed = json.loads(content)
                json.dump(parsed, f, indent=2, ensure_ascii=False)
            except Exception:
                f.write(content)
    print(f"✅ Audit report saved to {filepath}")


def generate_pdf_report_from_audit(json_data: dict, output_path: Path):
    doc = SimpleDocTemplate(str(output_path), pagesize=A4)
    story = []
    styles = getSampleStyleSheet()

    # Custom styles
    title_style = styles['Title']
    heading_style = styles['Heading2']
    body_style = styles['BodyText']
    bold_style = ParagraphStyle(name='Bold', parent=body_style, fontName='Helvetica-Bold')

    # === Cover Page ===
    story.append(Paragraph("Smart Contract Audit Report", title_style))
    story.append(Spacer(1, 20))
    story.append(Paragraph(f"Contract: <b>{json_data.get('contract_name', 'Unnamed')}</b>", body_style))
    story.append(Paragraph(f"Audit Date: {datetime.now().strftime('%Y-%m-%d')}", body_style))
    story.append(Spacer(1, 30))
    story.append(Paragraph("This document contains the results of an automated vulnerability analysis and audit of the smart contract. The results include issue classification, severity levels, reasons, and recommendations.", body_style))
    story.append(PageBreak())

    # === Summary ===
    summary = json_data.get("summary", {})
    story.append(Paragraph("Audit Summary", heading_style))
    summary_data = [
        ["Issues Found", summary.get("issues_found", "N/A")],
        ["Critical", summary.get("critical", "0")],
        ["High", summary.get("high", "0")],
        ["Medium", summary.get("medium", "0")],
        ["Low", summary.get("low", "0")],
        ["Overall Risk Level", summary.get("general_risk_level", "Unknown")],
    ]
    table = Table(summary_data, hAlign='LEFT')
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.lightgrey),
        ("TEXTCOLOR", (0, 0), (-1, -1), colors.black),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 10),
        ("BOTTOMPADDING", (0, 0), (-1, 0), 6),
        ("BACKGROUND", (0, 1), (-1, -1), colors.whitesmoke),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
    ]))
    story.append(table)
    story.append(Spacer(1, 20))
    story.append(Paragraph("Summary Comment:", bold_style))
    story.append(Paragraph(summary.get("overall_comments", "No additional comments."), body_style))
    story.append(PageBreak())

    # === Vulnerability Details ===
    vulns = json_data.get("vulnerabilities", [])
    story.append(Paragraph("Detailed Findings", heading_style))

    if not vulns:
        story.append(Paragraph("No vulnerabilities were found in this contract.", body_style))
    else:
        for idx, vuln in enumerate(vulns, 1):
            story.append(Paragraph(f"Issue #{idx}: {vuln.get('title')}", bold_style))
            story.append(Paragraph(f"Content: {vuln.get('content')}", body_style))
            story.append(Paragraph(f"Severity: <b>{vuln.get('severity')}</b>", body_style))
            story.append(Spacer(1, 4))

            if not vuln.get("is_valid", True):
                story.append(Paragraph("⚠️ This finding was determined to be a false positive and is not considered valid.", body_style))
            else:
                story.append(Paragraph("Reason:", bold_style))
                story.append(Paragraph(vuln.get("reason", "N/A"), body_style))
                story.append(Spacer(1, 4))
                story.append(Paragraph("Recommendation:", bold_style))
                story.append(Paragraph(vuln.get("recommendation", "N/A"), body_style))
            story.append(Spacer(1, 15))

    # === Build the PDF ===
    doc.build(story)
    print(f"📄 PDF report generated at {output_path}")


def run_audit_agent(detected_errors: str, contract_code: str, contract_name: str):
    print("🛡️  Starting audit agent...")

    # Step 1: Build prompt
    prompt = build_audit_prompt(detected_errors, contract_code)

    # Step 2: Generate report via GPT
    audit_result = call_gpt4o(prompt)
    start_index = audit_result.find("{")
    end_index = audit_result.rfind("}")
    audit_result = audit_result[start_index:end_index + 1]
    # Step 3: Save to JSON
    result_filename = get_next_filename(OUTPUT_DIR, contract_name)
    save_audit_result(audit_result, result_filename)

    # Step 4: PDF report generation (not implemented yet)
    # try:
    #     parsed_json = json.loads(audit_result)
    #     pdf_path = result_filename.with_suffix('.pdf')
    #     generate_pdf_report_from_audit(parsed_json, pdf_path)
    # except Exception as e:
    #     print("⚠️ Failed to generate PDF:", e)

    return audit_result

#
# with open(r'C:\Users\zkjg\PycharmProjects\newPaper\knowledgeBase\reports\Visor_audit.json', 'r') as f:
#     parsed_json = json.load(f)
#
# generate_pdf_report_from_audit(parsed_json, Path(r'C:\Users\zkjg\PycharmProjects\newPaper\knowledgeBase\reports\Visor_audit.pdf'))
